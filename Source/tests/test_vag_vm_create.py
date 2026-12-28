#!/usr/bin/env python3
"""Comprehensive tests for vag_iso_inspect.py, ExpressInstall templates, and vag-vm-create.py.

Exercises:
  1. Continuous NT (major, minor, build) parser & hardware capability model across
     Windows 2000 (5.0.2195), Whistler/XP (RTM..SP3, x86 & x64), Server 2003
     (5.2.3790), Longhorn (pre-reset 4074 & post-reset 5270), Vista, Win7, Win8
     (DP/CP/RP/RTM), Win8.1 (Preview/Update), 2014 Technical Preview (6.4.9841),
     Win10 (TP 9926 / 1507..22H2 / Server), Win11 (21996..28000+), and future builds.
  2. Real synthetic ISO round-trip tests (built via macOS hdiutil) covering:
     - Dual-arch AIO ISOs (`x64/sources/install.wim` + `x86/sources/install.wim`)
     - Early Longhorn 4074 legacy WIM fallback -> TXTSETUP.SIF + PE VS_FIXEDFILEINFO
     - XP x64 (`AMD64/TXTSETUP.SIF` with `I386/` fallback + quoted semicolons)
     - Win2000 (`5.0.2195` without fabricating build 2600)
     - Win11 x64 (`26100`) & 6.4 Technical Preview (`9841`) accepted (`supported=True`)
       with Win11 LabConfig TPM/SecureBoot/RAM/CPU/Storage bypass + BypassNRO XML.
  3. Multilingual Autounattend.xml, NT5/XP/Win2k WINNT.SIF, 1.44 MB FAT12 floppy
     roundtrip + real macOS kernel msdos mount, atomic --overwrite safety, and
     zero-external-ISO qemu-img Golden Base lifecycle.
  4. Real-ISO integration tests gated by `VAG_INSTALLERS_DIR` (generic for any
     contributor ISO collection) and optional `VAG_INSTALLERS_ASSERT_ZH14=1`.
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET


REPO_ROOT = Path(__file__).resolve().parent.parent.parent
TOOLS_DIR = REPO_ROOT / "Source" / "tools"
CLI_SCRIPT = TOOLS_DIR / "vag-vm-create.py"
EXPRESS_DIR = TOOLS_DIR / "ExpressInstall"
_ENV_ISO_DIR = os.environ.get("VAG_INSTALLERS_DIR", "").strip()
REAL_ISO_DIR = Path(_ENV_ISO_DIR).expanduser() if _ENV_ISO_DIR else None
ASSERT_ZH14 = os.environ.get("VAG_INSTALLERS_ASSERT_ZH14", "").strip() == "1"
QEMU_IMG = REPO_ROOT / "Source/Build/QEMU-arm64/qemu-img"
if not QEMU_IMG.is_file():
    QEMU_IMG = REPO_ROOT / "Source/Build/qemu-win-appkit/qemu-img"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import vag_iso_inspect as iso_inspect  # noqa: E402


def _load_cli_module():
    spec = importlib.util.spec_from_file_location("vag_vm_create_mod", CLI_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["vag_vm_create_mod"] = mod
    spec.loader.exec_module(mod)
    return mod


cli = _load_cli_module()

UNATTEND_NS = {
    "u": "urn:schemas-microsoft-com:unattend",
    "wcm": "http://schemas.microsoft.com/WMIConfig/2002/State",
}


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CLI_SCRIPT), *args],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
    )


def _find_real_iso(substring: str) -> Path:
    assert REAL_ISO_DIR is not None
    matches = [p for p in sorted(REAL_ISO_DIR.rglob("*.iso")) if substring in p.name]
    if len(matches) != 1:
        raise AssertionError(f"Expected 1 ISO matching {substring!r}, found {len(matches)}: {matches}")
    return matches[0]


def _make_minimal_wim_bytes(xml_text: str, wim_version: int = 68864) -> bytes:
    """Construct a valid 208-byte WIMHEADER_V1_PACKED + UTF-16LE XML payload."""
    xml_bytes = b"\xff\xfe" + xml_text.encode("utf-16-le")
    hdr = bytearray(208)
    hdr[0:8] = b"MSWIM\x00\x00\x00"
    struct.pack_into("<II", hdr, 8, 208, wim_version)
    xml_offset = 208
    struct.pack_into("<QQQ", hdr, 72, len(xml_bytes), xml_offset, len(xml_bytes))
    return bytes(hdr) + xml_bytes


def _make_minimal_pe_with_version(machine: int, major: int, minor: int, build: int, revision: int) -> bytes:
    """Build a tiny valid PE32/PE32+ image containing an RT_VERSION VS_FIXEDFILEINFO resource."""
    is_pe64 = machine in (0x8664, 0xAA64)
    opt_magic = 0x20B if is_pe64 else 0x10B
    opt_size = 240 if is_pe64 else 224
    e_lfanew = 0x80
    rsrc_rva = 0x1000
    rsrc_raw = 0x200

    # Resource layout inside .rsrc section (relative to rsrc_base):
    #   0x00: L1 dir (16B) + 1 entry (8B) -> L2 at 0x20
    #   0x20: L2 dir (16B) + 1 entry (8B) -> L3 at 0x40
    #   0x40: L3 dir (16B) + 1 entry (8B) -> DataEntry at 0x60
    #   0x60: DataEntry (16B) -> blob at rsrc_rva + 0x80 (size 0x40)
    #   0x80: VS_FIXEDFILEINFO payload
    rsrc = bytearray(0x100)
    struct.pack_into("<HH", rsrc, 0x00 + 12, 0, 1)
    struct.pack_into("<II", rsrc, 0x00 + 16, 16, 0x80000000 | 0x20)  # RT_VERSION=16
    struct.pack_into("<HH", rsrc, 0x20 + 12, 0, 1)
    struct.pack_into("<II", rsrc, 0x20 + 16, 1, 0x80000000 | 0x40)
    struct.pack_into("<HH", rsrc, 0x40 + 12, 0, 1)
    struct.pack_into("<II", rsrc, 0x40 + 16, 0x0409, 0x60)
    struct.pack_into("<II", rsrc, 0x60, rsrc_rva + 0x80, 0x40)
    struct.pack_into(
        "<IIII",
        rsrc,
        0x80,
        0xFEEF04BD,
        0x00010000,
        ((major & 0xFFFF) << 16) | (minor & 0xFFFF),
        ((build & 0xFFFF) << 16) | (revision & 0xFFFF),
    )

    buf = bytearray(rsrc_raw + len(rsrc))
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<HH", buf, e_lfanew + 4, machine, 1)
    struct.pack_into("<H", buf, e_lfanew + 20, opt_size)
    opt_off = e_lfanew + 24
    struct.pack_into("<H", buf, opt_off, opt_magic)
    dd_off = opt_off + (112 if is_pe64 else 96)
    num_rva_off = opt_off + (108 if is_pe64 else 92)
    struct.pack_into("<I", buf, num_rva_off, 16)
    struct.pack_into("<II", buf, dd_off + 16, rsrc_rva, len(rsrc))  # DataDirectory[2] = .rsrc

    sec_off = opt_off + opt_size
    buf[sec_off : sec_off + 8] = b".rsrc\x00\x00\x00"
    struct.pack_into("<IIII", buf, sec_off + 8, len(rsrc), rsrc_rva, len(rsrc), rsrc_raw)
    buf[rsrc_raw : rsrc_raw + len(rsrc)] = rsrc
    return bytes(buf)


def _make_iso_from_dir(src_dir: Path, out_iso: Path) -> None:
    subprocess.run(
        ["hdiutil", "makehybrid", "-iso", "-joliet", "-o", str(out_iso), str(src_dir)],
        check=True,
        capture_output=True,
        text=True,
    )


class TestContinuousNTVersionAndCrossEraProfiles(unittest.TestCase):
    def test_dotted_and_bare_nt_version_parsing(self) -> None:
        # Must NEVER misparse dotted strings like "6.0.4074" as build 6!
        self.assertEqual(iso_inspect.parse_nt_version("6.0.4074"), iso_inspect.NTVersion(6, 0, 4074))
        self.assertEqual(iso_inspect.parse_nt_version("6.4.9841"), iso_inspect.NTVersion(6, 4, 9841))
        self.assertEqual(iso_inspect.parse_nt_version("10.0.9926"), iso_inspect.NTVersion(10, 0, 9926))
        self.assertEqual(
            iso_inspect.parse_nt_version("10.0.22621.3007"),
            iso_inspect.NTVersion(10, 0, 22621, 3007),
        )
        self.assertEqual(iso_inspect.parse_nt_version("10.0.28000"), iso_inspect.NTVersion(10, 0, 28000))
        self.assertEqual(iso_inspect.parse_nt_version("10.0.30000"), iso_inspect.NTVersion(10, 0, 30000))
        self.assertEqual(iso_inspect.parse_nt_version("5.0.2195"), iso_inspect.NTVersion(5, 0, 2195))
        self.assertEqual(iso_inspect.parse_nt_version("5.2.3790"), iso_inspect.NTVersion(5, 2, 3790))

        # Bare build inference
        self.assertEqual(iso_inspect.parse_nt_version("2195"), iso_inspect.NTVersion(5, 0, 2195))
        self.assertEqual(iso_inspect.parse_nt_version("4074"), iso_inspect.NTVersion(6, 0, 4074))
        self.assertEqual(iso_inspect.parse_nt_version("8102"), iso_inspect.NTVersion(6, 2, 8102))
        self.assertEqual(iso_inspect.parse_nt_version("9841"), iso_inspect.NTVersion(6, 4, 9841))
        self.assertEqual(iso_inspect.parse_nt_version("22631"), iso_inspect.NTVersion(10, 0, 22631))
        self.assertEqual(iso_inspect.parse_nt_version("30000"), iso_inspect.NTVersion(10, 0, 30000))

        # Context-sensitive marketing aliases & XP x64 default
        self.assertEqual(iso_inspect.parse_nt_version("22h2", guest_hint="win10").build, 19045)
        self.assertEqual(iso_inspect.parse_nt_version("22h2", guest_hint="win11").build, 22621)
        self.assertEqual(iso_inspect.parse_nt_version("", guest_hint="winxp", arch_hint="x64"), iso_inspect.NTVersion(5, 2, 3790))

    def test_cross_era_classification_and_continuous_hardware_profiles(self) -> None:
        matrix = [
            # (maj, min, bld, arch, sp, srv, exp_guest, exp_prev, exp_chip, exp_bus, exp_nic, exp_aud, exp_xhci, exp_nvme)
            (5, 0, 2195, "x86", 4, False, "win2k", False, "pc", "ide", "rtl8139", "ac97", False, False),
            (5, 1, 2419, "x86", 0, False, "winxp", True, "pc", "ide", "rtl8139", "ac97", False, False),
            (5, 1, 2600, "x86", 0, False, "winxp", False, "pc", "ide", "rtl8139", "ac97", False, False),
            (5, 2, 3790, "x64", 2, False, "winxp", False, "pc", "ide", "rtl8139", "ac97", False, False),
            (5, 2, 3790, "x64", 2, True, "windows", False, "pc", "ide", "rtl8139", "ac97", False, False),
            (6, 0, 4074, "x86", 0, False, "longhorn", True, "pc", "ide", "rtl8139", "ac97", False, False),
            (6, 0, 5270, "x64", 0, False, "longhorn", True, "pc", "ahci", "e1000", "usb-audio", False, False),
            (6, 0, 6002, "x64", 2, False, "vista", False, "pc", "ahci", "e1000", "usb-audio", False, False),
            (6, 1, 7000, "x64", 0, False, "win7", True, "pc", "ahci", "e1000", "intel-hda", False, False),
            (6, 1, 7601, "x64", 1, False, "win7", False, "pc", "ahci", "e1000", "intel-hda", False, False),
            (6, 2, 8102, "x64", 0, False, "win8", True, "q35", "ahci", "e1000e", "ich9-intel-hda", True, False),
            (6, 2, 8250, "x86", 0, False, "win8", True, "pc", "ahci", "e1000e", "intel-hda", True, False),
            (6, 3, 9431, "x64", 0, False, "win81", True, "q35", "ahci", "e1000e", "ich9-intel-hda", True, True),
            (6, 4, 9841, "x64", 0, False, "win10", True, "q35", "ahci", "e1000e", "ich9-intel-hda", True, True),
            (10, 0, 9926, "x64", 0, False, "win10", True, "q35", "ahci", "e1000e", "ich9-intel-hda", True, True),
            (10, 0, 10240, "x86", 0, False, "win10", False, "pc", "ahci", "e1000e", "intel-hda", True, True),
            (10, 0, 19045, "x64", 0, False, "win10", False, "q35", "nvme", "e1000e", "ich9-intel-hda", True, True),
            (10, 0, 21996, "x64", 0, False, "win11", True, "q35", "nvme", "e1000e", "ich9-intel-hda", True, True),
            (10, 0, 26100, "x64", 0, False, "win11", False, "q35", "nvme", "e1000e", "ich9-intel-hda", True, True),
            (10, 0, 28000, "x64", 0, False, "win11", False, "q35", "nvme", "e1000e", "ich9-intel-hda", True, True),
            (10, 0, 30000, "x64", 0, False, "win11", False, "q35", "nvme", "e1000e", "ich9-intel-hda", True, True),
            (11, 0, 1000, "x64", 0, False, "windows", False, "q35", "nvme", "e1000e", "ich9-intel-hda", True, True),
        ]
        for (
            maj, mn, bld, arch, sp, srv,
            exp_guest, exp_prev, exp_chip, exp_bus, exp_nic, exp_aud, exp_xhci, exp_nvme,
        ) in matrix:
            with self.subTest(ver=f"{maj}.{mn}.{bld}", arch=arch, srv=srv):
                cls = iso_inspect.classify_windows_version(maj, mn, bld, sp_level=sp, arch=arch, is_server=srv)
                self.assertEqual(cls.guest, exp_guest)
                self.assertEqual(cls.is_preview, exp_prev)
                self.assertEqual(cls.is_server, srv)
                prof = cli.default_hardware_profile(cls.guest, arch, f"{maj}.{mn}.{bld}", is_server=srv)
                if exp_guest == "winxp":
                    self.assertEqual((prof.cpu_count, prof.memory_mib), (2, 3072))
                    self.assertEqual(prof.disk_gib, 64 if arch == "x64" else 32)
                self.assertEqual(prof.chipset, exp_chip)
                self.assertEqual(prof.storage_bus, exp_bus)
                self.assertEqual(prof.network_adapter, exp_nic)
                self.assertEqual(prof.audio_device, exp_aud)
                self.assertEqual(prof.capabilities.has_inbox_xhci, exp_xhci)
                self.assertEqual(prof.capabilities.has_inbox_nvme, exp_nvme)
                exp_fw = "ovmf-x64" if prof.capabilities.supports_ovmf64 else "seabios"
                self.assertEqual(prof.firmware_source, exp_fw)
                if prof.capabilities.supports_ovmf64:
                    prof_no_efi = cli.default_hardware_profile(
                        cls.guest, arch, f"{maj}.{mn}.{bld}", is_server=srv, has_efi_boot_x64=False
                    )
                    self.assertEqual(prof_no_efi.firmware_source, "seabios")
                if arch == "x86":
                    self.assertLess(prof.memory_mib, 3584)

    def test_canonical_tier2_ux_defaults_matrix(self) -> None:
        # Mirror #178 Canonical Windows UX Defaults Matrix across all eras
        cases = [
            # (guest, arch, ver, exp_gpu, exp_retina, exp_mode, exp_auto_dpi, exp_hz, exp_https, exp_auto_off, exp_auto_on)
            ("winxp", "x86", "5.1.2600", "vga", False, "scaled", False, "60", False, "nearest", "nearest"),
            ("vista", "x64", "6.0.6002", "neptune", False, "scaled", False, "60", True, "nearest", "linear"),
            ("win7", "x64", "6.1.7601", "neptune", False, "scaled", False, "60", True, "nearest", "linear"),
            ("win8", "x64", "6.2.9200", "neptune", False, "scaled", False, "auto", False, "nearest", "linear"),
            ("win8", "x86", "6.2.9200", "neptune", False, "scaled", False, "auto", False, "nearest", "linear"),
            ("win81", "x64", "6.3.9600", "neptune", True, "space", True, "auto", False, "nearest", "linear"),
            ("win81", "x86", "6.3.9600", "neptune", True, "space", True, "auto", False, "nearest", "linear"),
            ("win10", "x64", "10.0.10240", "neptune", True, "space", True, "auto", False, "nearest", "linear"),
            ("win10", "x64", "10.0.19045", "neptune", True, "space", True, "auto", False, "nearest", "linear"),
            ("win11", "x64", "10.0.26100", "neptune", True, "space", True, "auto", False, "nearest", "linear"),
        ]
        for (
            guest, arch, ver, exp_gpu, exp_ret, exp_mode, exp_dpi, exp_hz, exp_https, exp_f_off, exp_f_on,
        ) in cases:
            with self.subTest(guest=guest, arch=arch, ver=ver):
                prof = cli.default_hardware_profile(guest, arch, ver)
                self.assertEqual(prof.windows_gpu, exp_gpu)
                self.assertEqual(prof.retina_enabled, exp_ret)
                self.assertEqual(prof.display_mode, exp_mode)
                self.assertEqual(prof.auto_display_scaling, exp_dpi)
                self.assertEqual(prof.display_refresh_rate, exp_hz)
                self.assertEqual(prof.modern_https, exp_https)
                for retina, fallback in ((False, exp_f_off), (True, exp_f_on)):
                    self.assertEqual(cli.resolve_auto_scaling_filter(
                        prof.nt_version, retina, supports_metalfx=True), "metalfx")
                    self.assertEqual(cli.resolve_auto_scaling_filter(
                        prof.nt_version, retina, supports_metalfx=False), fallback)
                pl = cli._create_machine_plist(
                    identifier="TEST-UUID",
                    profile=prof,
                    disk_gib=prof.disk_gib,
                    ssh_port=2222,
                    smb_port=1445,
                    optical_media=None,
                    express_setup_iso=None,
                    express_floppy=None,
                    install_state="uninstalled",
                )
                self.assertEqual(pl["RetinaEnabled"], exp_ret)
                self.assertEqual(pl["DisplayMode"], exp_mode)
                self.assertEqual(pl["AutoDisplayScalingEnabled"], exp_dpi)
                self.assertEqual(pl["DisplayScalingFilter"], "auto")
                self.assertEqual(pl["DisplayRefreshRate"], exp_hz)
                self.assertEqual(pl["WindowsGPU"], exp_gpu)
                self.assertEqual(pl["SharedFolderBackend"], "auto")
                exp_vram = cli.default_vram_mib(arch, build=prof.nt_version.build)
                self.assertEqual(pl["WindowsVRAMMiB"], exp_vram)
                self.assertEqual(prof.capabilities.has_virtiofs, prof.nt_version.build >= 7601)
                self.assertTrue(pl["ClipboardEnabled"])
                self.assertTrue(pl["RelativeMouseRawInput"])
                self.assertTrue(pl["DynamicResolutionEnabled"])

    def test_host_memory_vram_defaults_and_caps(self) -> None:
        live_host = cli.host_physical_memory_mib()
        self.assertGreaterEqual(live_host, 1024)
        cases = [
            (7168, "x64", 2048, 4096),
            (8192, "x64", 2048, 4096),
            (8193, "x64", 4096, 8192),
            (16384, "x64", 4096, 8192),
            (65536, "x64", 4096, 8192),
            (8192, "x86", 2048, 2048),
            (16384, "x86", 2048, 2048),
            (65536, "x86", 2048, 2048),
        ]
        for host_mib, arch, exp_def, exp_max in cases:
            with self.subTest(host_mib=host_mib, arch=arch):
                self.assertEqual(cli.default_vram_mib(arch, host_mib), exp_def)
                self.assertEqual(cli.max_vram_mib(arch, host_mib), exp_max)
                # Independent of guest RAM (Win7 4G vs Win10 8G produce identical VRAM for same host RAM).
                p_w7 = cli.default_hardware_profile("win7", arch, "6.1.7601", host_memory_mib=host_mib)
                p_w10 = cli.default_hardware_profile("win10", arch, "10.0.19045", host_memory_mib=host_mib)
                self.assertEqual(p_w7.vram_mib, exp_def)
                self.assertEqual(p_w10.vram_mib, exp_def)
                cli.validate_vram_mib(arch, exp_def, host_mib)
                cli.validate_vram_mib(arch, exp_max, host_mib)
                if exp_max < 8192:
                    with self.assertRaises(ValueError):
                        cli.validate_vram_mib(arch, 8192, host_mib)
                if arch == "x86":
                    with self.assertRaises(ValueError):
                        cli.validate_vram_mib(arch, 4096, host_mib)
                # Windows Vista and earlier (build < 7000) strictly cap at 2048 MiB even on 64-bit high-RAM hosts.
                p_vista = cli.default_hardware_profile("vista", arch, "6.0.6002", host_memory_mib=host_mib)
                self.assertEqual(p_vista.vram_mib, 2048)
                self.assertEqual(cli.default_vram_mib(arch, host_mib, build=6002), 2048)
                self.assertEqual(cli.max_vram_mib(arch, host_mib, build=6002), 2048)
                cli.validate_vram_mib(arch, 2048, host_mib, build=6002)
                with self.assertRaises(ValueError):
                    cli.validate_vram_mib(arch, 4096, host_mib, build=6002)
                with self.assertRaises(ValueError):
                    cli.validate_vram_mib(arch, 8192, host_mib, build=6002)


class TestSyntheticISOFallbacksAIOAndWin11(unittest.TestCase):
    def test_synthetic_dual_arch_aio_and_win11_x64_and_longhorn_and_xp64_and_win2k(self) -> None:
        tmp_root = Path(tempfile.mkdtemp(prefix="vag-test-cli-synth-isos-", dir="/tmp"))
        try:
            # 1. Dual-arch AIO ISO (`x64/sources/install.wim` + `x86/sources/install.wim`)
            aio_dir = tmp_root / "aio_src"
            (aio_dir / "x64" / "sources").mkdir(parents=True)
            (aio_dir / "x86" / "sources").mkdir(parents=True)
            (aio_dir / "x64" / "efi" / "boot").mkdir(parents=True)
            (aio_dir / "x64" / "efi" / "boot" / "bootx64.efi").write_bytes(b"MZ")
            wim_x64 = _make_minimal_wim_bytes(
                '<WIM><IMAGE INDEX="1"><NAME>Windows 10 Pro</NAME><DISPLAYNAME>Windows 10 Pro</DISPLAYNAME>'
                '<WINDOWS><ARCH>9</ARCH><EDITIONID>Professional</EDITIONID>'
                '<VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>19045</BUILD><SPBUILD>6456</SPBUILD><SPLEVEL>0</SPLEVEL></VERSION>'
                '<LANGUAGES><LANGUAGE>en-US</LANGUAGE><DEFAULT>en-US</DEFAULT></LANGUAGES></WINDOWS></IMAGE></WIM>'
            )
            wim_x86 = _make_minimal_wim_bytes(
                '<WIM><IMAGE INDEX="1"><NAME>Windows 10 Pro</NAME><DISPLAYNAME>Windows 10 Pro</DISPLAYNAME>'
                '<WINDOWS><ARCH>0</ARCH><EDITIONID>Professional</EDITIONID>'
                '<VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>19045</BUILD><SPBUILD>6456</SPBUILD><SPLEVEL>0</SPLEVEL></VERSION>'
                '<LANGUAGES><LANGUAGE>en-US</LANGUAGE><DEFAULT>en-US</DEFAULT></LANGUAGES></WINDOWS></IMAGE></WIM>'
            )
            (aio_dir / "x64" / "sources" / "install.wim").write_bytes(wim_x64)
            (aio_dir / "x86" / "sources" / "install.wim").write_bytes(wim_x86)
            aio_iso = tmp_root / "dual_aio.iso"
            _make_iso_from_dir(aio_dir, aio_iso)

            res_default = iso_inspect.inspect_iso(aio_iso)
            self.assertEqual(res_default.arch, "x64")
            self.assertEqual(res_default.available_arches, ["x64", "x86"])
            self.assertTrue(res_default.supported)
            self.assertTrue(res_default.has_efi_boot_x64)

            res_x86 = iso_inspect.inspect_iso(aio_iso, preferred_arch="x86")
            self.assertEqual(res_x86.arch, "x86")
            self.assertIn("x86", res_x86.install_image_path.lower())

            # 2. Early Longhorn 4074 ISO: legacy unreadable WIM + TXTSETUP.SIF + stale 5.2.3790 PRODSPEC + 6.0.4074 SETUP.EXE PE
            lh_dir = tmp_root / "lh4074_src"
            (lh_dir / "SOURCES").mkdir(parents=True)
            (lh_dir / "I386").mkdir(parents=True)
            (lh_dir / "SOURCES" / "INSTALL.WIM").write_bytes(b"MSWIM\x00\x00\x00" + b"\x00" * 64)  # Pre-1.0 short header
            (lh_dir / "I386" / "TXTSETUP.SIF").write_bytes(
                b"[SetupData]\r\nMajorVersion = 6\r\nMinorVersion = 0\r\nArchitecture = i386\r\n"
                b"[nls]\r\nAnsiCodepage = c_1252.nls,1252\r\nUnicodeCasetable = l_intl.nls,0409\r\nDefaultLayout = 00000409\r\n"
            )
            (lh_dir / "I386" / "PRODSPEC.INI").write_bytes(
                b"[Product Specification]\r\nProduct=Windows Longhorn\r\n[Version]\r\nDriverVer=03/25/2003,5.2.3790.0\r\n"
            )
            (lh_dir / "SOURCES" / "SETUP.EXE").write_bytes(_make_minimal_pe_with_version(0x014C, 6, 0, 4074, 0))
            lh_iso = tmp_root / "longhorn_4074.iso"
            _make_iso_from_dir(lh_dir, lh_iso)

            res_lh = iso_inspect.inspect_iso(lh_iso)
            self.assertTrue(res_lh.supported)
            self.assertEqual(res_lh.guest, "longhorn")
            self.assertEqual(res_lh.arch, "x86")
            self.assertEqual(res_lh.build, "4074")
            self.assertTrue(res_lh.is_preview)
            self.assertEqual(res_lh.support_tier, "best-effort")
            self.assertTrue(res_lh.warnings, "Legacy WIM fallback should record a warning")

            # 3. XP Professional x64 (`AMD64/TXTSETUP.SIF` + `I386/SETUPP.INI` fallback + quoted semicolon in PRODSPEC.INI)
            xp64_dir = tmp_root / "xp64_src"
            (xp64_dir / "AMD64").mkdir(parents=True)
            (xp64_dir / "I386").mkdir(parents=True)
            (xp64_dir / "WIN51").write_bytes(b"Windows")
            (xp64_dir / "WIN51AP").write_bytes(b"Windows")
            (xp64_dir / "WIN51AP.SP2").write_bytes(b"Windows")
            (xp64_dir / "AMD64" / "TXTSETUP.SIF").write_bytes(
                b"[SetupData]\r\nMajorVersion = 5\r\nMinorVersion = 2\r\nArchitecture = amd64\r\n"
                b"[nls]\r\nAnsiCodepage = c_1252.nls,1252\r\nUnicodeCasetable = l_intl.nls,0409\r\nDefaultLayout = 00000409\r\n"
            )
            (xp64_dir / "I386" / "SETUPP.INI").write_bytes(b"[Pid]\r\nPid=76487270\r\n")
            (xp64_dir / "I386" / "PRODSPEC.INI").write_bytes(
                b'[Product Specification]\r\nProduct = "Windows XP;x64 Edition" ; trailing comment\r\n'
                b"[Version]\r\nDriverVer=03/25/2005,5.2.3790.1830\r\n"
            )
            xp64_iso = tmp_root / "xp_x64.iso"
            _make_iso_from_dir(xp64_dir, xp64_iso)

            res_xp64 = iso_inspect.inspect_iso(xp64_iso)
            self.assertTrue(res_xp64.supported)
            self.assertEqual(res_xp64.guest, "winxp")
            self.assertEqual(res_xp64.arch, "x64")
            self.assertEqual(res_xp64.build, "3790")
            self.assertFalse(res_xp64.is_server)
            assert res_xp64.xp is not None
            self.assertEqual(res_xp64.xp.channel, "Volume")
            self.assertEqual(res_xp64.xp.sp_level, 2)
            self.assertEqual(res_xp64.xp.product_name, "Windows XP;x64 Edition")

            # 4. Windows 2000 SP4 (`5.0.2195`, no PRODSPEC DriverVer -> must NOT fabricate build 2600!)
            w2k_dir = tmp_root / "win2k_src"
            (w2k_dir / "I386").mkdir(parents=True)
            (w2k_dir / "CDROM_NT.5").write_bytes(b"")
            (w2k_dir / "CDROMSP4.TST").write_bytes(b"")
            (w2k_dir / "I386" / "TXTSETUP.SIF").write_bytes(
                b"[SetupData]\r\nMajorVersion = 5\r\nMinorVersion = 0\r\nArchitecture = i386\r\n"
                b"[nls]\r\nAnsiCodepage = c_1252.nls,1252\r\nUnicodeCasetable = l_intl.nls,0409\r\nDefaultLayout = 00000409\r\n"
            )
            w2k_iso = tmp_root / "win2k_sp4.iso"
            _make_iso_from_dir(w2k_dir, w2k_iso)

            res_w2k = iso_inspect.inspect_iso(w2k_iso)
            self.assertTrue(res_w2k.supported)
            self.assertEqual(res_w2k.guest, "win2k")
            self.assertEqual(res_w2k.build, "2195")
            self.assertEqual(res_w2k.release_label, "SP4")
            self.assertEqual(res_w2k.support_tier, "best-effort")

            # 5. Windows 11 24H2 x64 (10.0.26100) + 2014 Technical Preview (6.4.9841) WIM ISOs
            w11_dir = tmp_root / "w11_src"
            (w11_dir / "sources").mkdir(parents=True)
            (w11_dir / "efi" / "boot").mkdir(parents=True)
            (w11_dir / "efi" / "boot" / "bootx64.efi").write_bytes(b"MZ")
            (w11_dir / "sources" / "install.wim").write_bytes(
                _make_minimal_wim_bytes(
                    '<WIM><IMAGE INDEX="1"><NAME>Windows 11 Pro</NAME><DISPLAYNAME>Windows 11 Pro</DISPLAYNAME>'
                    '<WINDOWS><ARCH>9</ARCH><EDITIONID>Professional</EDITIONID>'
                    '<VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>26100</BUILD><SPBUILD>1742</SPBUILD><SPLEVEL>0</SPLEVEL></VERSION>'
                    '<LANGUAGES><LANGUAGE>en-US</LANGUAGE><DEFAULT>en-US</DEFAULT></LANGUAGES></WINDOWS></IMAGE></WIM>'
                )
            )
            w11_iso = tmp_root / "win11_24h2_x64.iso"
            _make_iso_from_dir(w11_dir, w11_iso)

            res_w11 = iso_inspect.inspect_iso(w11_iso)
            self.assertTrue(res_w11.supported, "Win11 x64 MUST NOT be blocked!")
            self.assertEqual(res_w11.guest, "win11")
            self.assertEqual(res_w11.arch, "x64")
            self.assertEqual(res_w11.build, "26100")
            self.assertEqual(res_w11.release_label, "24H2")
            self.assertEqual(res_w11.support_tier, "supported")
            self.assertTrue(res_w11.requires_ovmf_tpm)

            # 26H2 (build 26300) classification & alias mapping
            cls_26h2 = iso_inspect.classify_windows_version(10, 0, 26300)
            self.assertEqual(cls_26h2.guest, "win11")
            self.assertEqual(cls_26h2.release_label, "26H2")
            self.assertEqual(cls_26h2.support_tier, "supported")
            self.assertTrue(cls_26h2.requires_ovmf_tpm)
            self.assertEqual(iso_inspect.parse_nt_version("26h2").build, 26300)

            tp64_dir = tmp_root / "tp64_src"
            (tp64_dir / "sources").mkdir(parents=True)
            (tp64_dir / "sources" / "install.wim").write_bytes(
                _make_minimal_wim_bytes(
                    '<WIM><IMAGE INDEX="1"><NAME>Windows Technical Preview</NAME>'
                    '<WINDOWS><ARCH>9</ARCH><EDITIONID>Professional</EDITIONID>'
                    '<VERSION><MAJOR>6</MAJOR><MINOR>4</MINOR><BUILD>9841</BUILD><SPBUILD>0</SPBUILD><SPLEVEL>0</SPLEVEL></VERSION>'
                    '<LANGUAGES><LANGUAGE>en-US</LANGUAGE><DEFAULT>en-US</DEFAULT></LANGUAGES></WINDOWS></IMAGE></WIM>'
                )
            )
            tp64_iso = tmp_root / "win_tp_64_9841.iso"
            _make_iso_from_dir(tp64_dir, tp64_iso)
            res_tp64 = iso_inspect.inspect_iso(tp64_iso)
            self.assertTrue(res_tp64.supported)
            self.assertEqual(res_tp64.guest, "win10")
            self.assertEqual(res_tp64.nt_major, 6)
            self.assertEqual(res_tp64.nt_minor, 4)
            self.assertEqual(res_tp64.build, "9841")
            self.assertTrue(res_tp64.is_preview)

            # Create a real VM from the synthetic Win11 x64 ISO and verify LabConfig + BypassNRO + Machine.plist
            if QEMU_IMG.is_file():
                lib = tmp_root / "lib"
                r_w11 = _run_cli(
                    "create",
                    "--iso",
                    str(w11_iso),
                    "--library",
                    str(lib),
                    "--guest-tools",
                    "skip",
                    "--json",
                )
                self.assertEqual(r_w11.returncode, 0, f"Win11 create failed: {r_w11.stderr}")
                out_w11 = json.loads(r_w11.stdout)
                pl = out_w11["machine_plist"]
                self.assertEqual(pl["Guest"], "win11")
                self.assertEqual(pl["GuestBuild"], "26100")
                self.assertEqual(pl["GuestVersion"], "10.0.26100")
                self.assertEqual(pl["MachineChipset"], "q35")
                self.assertEqual(pl["NetworkAdapter"], "e1000e")
                self.assertEqual(pl["AudioDevice"], "ich9-intel-hda")
                self.assertEqual(pl["FirmwareSource"], "ovmf-x64")
                self.assertTrue(pl["TPMEnabled"])
                self.assertFalse(out_w11["express"]["autounattend"]["win11_labconfig_bypass"])
                self.assertEqual(out_w11["express"]["autounattend"]["win11_labconfig_keys"], [])

                with iso_inspect.mount_iso_readonly(Path(out_w11["vm_bundle"]) / "State" / "VAGExpressSetup.iso") as mnt:
                    axml = iso_inspect.find_ci(mnt.mount_point, "Autounattend.xml")
                    assert axml is not None
                    raw = axml.read_bytes()
                    for required in (
                        b"BypassNRO",
                        b"stage-express.cmd",
                        b"VK7JG-NPHTM-C97JM-9MPGT-3V66T",
                    ):
                        self.assertIn(required, raw)
                    for forbidden in (
                        b"LabConfig",
                        b"BypassTPMCheck",
                        b"BypassSecureBootCheck",
                        b"BypassRAMCheck",
                        b"BypassCPUCheck",
                        b"BypassStorageCheck",
                    ):
                        self.assertNotIn(forbidden, raw)
                    self.assertIsNotNone(iso_inspect.find_ci(mnt.mount_point / "express", "stage-express.cmd"))
                    self.assertIsNotNone(iso_inspect.find_ci(mnt.mount_point / "express", "post-install.cmd"))

                # Win11 --no-tpm disables TPM and injects ONLY BypassTPMCheck (never BypassCPUCheck)
                r_w11_notpm = _run_cli(
                    "create", "--iso", str(w11_iso), "--name", "Win11 NoTPM", "--no-tpm",
                    "--library", str(lib), "--guest-tools", "skip", "--json",
                )
                self.assertEqual(r_w11_notpm.returncode, 0, f"Win11 --no-tpm failed: {r_w11_notpm.stderr}")
                out_notpm = json.loads(r_w11_notpm.stdout)
                self.assertFalse(out_notpm["machine_plist"]["TPMEnabled"])
                self.assertTrue(out_notpm["express"]["autounattend"]["win11_labconfig_bypass"])
                self.assertEqual(out_notpm["express"]["autounattend"]["win11_labconfig_keys"], ["BypassTPMCheck"])
                with iso_inspect.mount_iso_readonly(Path(out_notpm["vm_bundle"]) / "State" / "VAGExpressSetup.iso") as mnt:
                    axml = iso_inspect.find_ci(mnt.mount_point, "Autounattend.xml")
                    assert axml is not None
                    raw_notpm = axml.read_bytes()
                    self.assertIn(b"BypassTPMCheck", raw_notpm)
                    for forbidden in (b"BypassSecureBootCheck", b"BypassCPUCheck", b"BypassRAMCheck", b"BypassStorageCheck"):
                        self.assertNotIn(forbidden, raw_notpm)

                # Win11 below RAM/disk minimums injects ONLY BypassRAMCheck + BypassStorageCheck
                r_w11_low = _run_cli(
                    "create", "--iso", str(w11_iso), "--name", "Win11 LowHW",
                    "--memory", "3072", "--disk-gb", "32",
                    "--library", str(lib), "--guest-tools", "skip", "--json",
                )
                self.assertEqual(r_w11_low.returncode, 0, f"Win11 low-HW failed: {r_w11_low.stderr}")
                out_low = json.loads(r_w11_low.stdout)
                self.assertTrue(out_low["machine_plist"]["TPMEnabled"])
                self.assertEqual(
                    out_low["express"]["autounattend"]["win11_labconfig_keys"],
                    ["BypassRAMCheck", "BypassStorageCheck"],
                )

                # Win10 UEFI defaults TPMEnabled=False, honors --tpm, rejects --tpm on Win7/SeaBIOS
                r_w10_def = _run_cli(
                    "create", "--guest", "win10", "--arch", "x64", "--name", "Win10 DefTPM",
                    "--library", str(lib), "--no-express", "--json",
                )
                self.assertEqual(r_w10_def.returncode, 0, r_w10_def.stderr)
                self.assertFalse(json.loads(r_w10_def.stdout)["machine_plist"]["TPMEnabled"])

                r_w10_tpm = _run_cli(
                    "create", "--guest", "win10", "--arch", "x64", "--name", "Win10 OptInTPM", "--tpm",
                    "--library", str(lib), "--no-express", "--json",
                )
                self.assertEqual(r_w10_tpm.returncode, 0, r_w10_tpm.stderr)
                self.assertTrue(json.loads(r_w10_tpm.stdout)["machine_plist"]["TPMEnabled"])

                r_w7_tpm = _run_cli(
                    "create", "--guest", "win7", "--arch", "x64", "--name", "Win7 BadTPM", "--tpm",
                    "--library", str(lib), "--no-express",
                )
                self.assertNotEqual(r_w7_tpm.returncode, 0, "--tpm must be rejected on Win7")

                r_w11_bios_tpm = _run_cli(
                    "create", "--guest", "win11", "--arch", "x64", "--name", "Win11 BiosBadTPM",
                    "--firmware", "seabios", "--tpm",
                    "--library", str(lib), "--no-express",
                )
                self.assertNotEqual(r_w11_bios_tpm.returncode, 0, "--tpm must be rejected on SeaBIOS")
        finally:
            shutil.rmtree(tmp_root, ignore_errors=True)


class TestSyntheticMultilingualParsingAndXML(unittest.TestCase):
    def test_vista_missing_editionid_falls_back_to_flags(self) -> None:
        xml = """<?xml version="1.0" encoding="utf-16"?>
<WIM>
  <IMAGE INDEX="1">
    <NAME>Windows Vista HOMEBASIC</NAME>
    <DISPLAYNAME>Windows Vista Home Basic</DISPLAYNAME>
    <FLAGS>HOMEBASIC</FLAGS>
    <TOTALBYTES>7000000000</TOTALBYTES>
    <WINDOWS>
      <ARCH>0</ARCH>
      <VERSION><MAJOR>6</MAJOR><MINOR>0</MINOR><BUILD>6002</BUILD><SPBUILD>18005</SPBUILD><SPLEVEL>2</SPLEVEL></VERSION>
      <LANGUAGES><LANGUAGE>en-US</LANGUAGE><DEFAULT>en-US</DEFAULT></LANGUAGES>
    </WINDOWS>
  </IMAGE>
  <IMAGE INDEX="4">
    <NAME>Windows Vista ULTIMATE</NAME>
    <DISPLAYNAME>Windows Vista Ultimate</DISPLAYNAME>
    <FLAGS>ULTIMATE</FLAGS>
    <TOTALBYTES>8500000000</TOTALBYTES>
    <WINDOWS>
      <ARCH>0</ARCH>
      <VERSION><MAJOR>6</MAJOR><MINOR>0</MINOR><BUILD>6002</BUILD><SPBUILD>18005</SPBUILD><SPLEVEL>2</SPLEVEL></VERSION>
      <LANGUAGES><LANGUAGE>en-US</LANGUAGE><DEFAULT>en-US</DEFAULT></LANGUAGES>
    </WINDOWS>
  </IMAGE>
</WIM>""".encode("utf-16-le")
        images = iso_inspect.parse_wim_xml_bytes(b"\xff\xfe" + xml)
        self.assertEqual(len(images), 2)
        rec = iso_inspect.choose_recommended_image(images)
        assert rec is not None
        self.assertEqual(rec.index, 4)
        self.assertEqual(rec.edition_id, "")
        self.assertEqual(rec.flags, "ULTIMATE")
        self.assertEqual(rec.sku_id, "ultimate")
        self.assertEqual(rec.guest, "vista")
        self.assertEqual(rec.arch, "x86")
        self.assertEqual(rec.default_language, "en-US")

    def test_multilingual_autounattend_locales_and_build_scoped_oobe(self) -> None:
        cases = [
            # (guest, build, arch, lang, tz_iana, expected_tz, add_us, firmware, expected_part)
            ("longhorn", 5270, "x64", "en-US", "UTC", "UTC", False, "seabios", "1"),
            ("vista", 6002, "x86", "en-US", "America/Los_Angeles", "Pacific Standard Time", False, "seabios", "1"),
            ("win7", 7601, "x64", "zh-CN", "Asia/Shanghai", "China Standard Time", True, "seabios", "1"),
            ("win8", 9200, "x64", "ja-JP", "Asia/Tokyo", "Tokyo Standard Time", True, "seabios", "1"),
            ("win81", 9600, "x64", "de-DE", "Europe/Berlin", "W. Europe Standard Time", False, "ovmf-x64", "3"),
            ("win10", 9841, "x64", "en-US", "UTC", "UTC", False, "seabios", "1"),
            ("win10", 19045, "x64", "fr-FR", "Europe/Paris", "Romance Standard Time", False, "ovmf-x64", "3"),
            ("win10", 19045, "x86", "zh-TW", "Asia/Taipei", "Taipei Standard Time", True, "seabios", "1"),
            ("win11", 26100, "x64", "en-US", "America/New_York", "Eastern Standard Time", False, "ovmf-x64", "3"),
        ]
        for guest, bld, arch, lang, tz_iana, exp_tz, add_us, fw, exp_part in cases:
            with self.subTest(guest=guest, build=bld, arch=arch, lang=lang, firmware=fw):
                win_tz, _ = cli.resolve_timezone(tz_iana)
                self.assertEqual(win_tz, exp_tz)
                in_loc = cli.resolve_input_locale(lang, None, add_us)
                pkey = cli.resolve_product_key(guest, "professional", "Retail", 0, None, build=bld)
                xml_bytes = cli.build_autounattend_xml(
                    guest=guest,
                    arch=arch,
                    image_index=4,
                    winpe_lang=lang,
                    install_lang=lang,
                    input_locale=in_loc,
                    system_locale=lang,
                    user_locale=lang,
                    windows_timezone=win_tz,
                    username="User",
                    password="",
                    computer_name="VAG-TEST",
                    product_key=pkey,
                    firmware=fw,
                    build=bld,
                    has_winpe_drivers=(guest == "win81"),
                )
                self.assertFalse(xml_bytes.startswith(b"\xef\xbb\xbf"), "Must not have UTF-8 BOM")
                root = ET.fromstring(xml_bytes.decode("utf-8"))

                meta_key = root.find(".//u:ImageInstall/u:OSImage/u:InstallFrom/u:MetaData/u:Key", UNATTEND_NS)
                meta_val = root.find(".//u:ImageInstall/u:OSImage/u:InstallFrom/u:MetaData/u:Value", UNATTEND_NS)
                assert meta_key is not None and meta_val is not None
                self.assertEqual(meta_key.text, "/IMAGE/INDEX")
                self.assertEqual(meta_val.text, "4")

                part_id = root.find(".//u:ImageInstall/u:OSImage/u:InstallTo/u:PartitionID", UNATTEND_NS)
                assert part_id is not None
                self.assertEqual(part_id.text, exp_part)
                part_types = [el.text for el in root.findall(".//u:CreatePartition/u:Type", UNATTEND_NS)]
                self.assertEqual(part_types, ["EFI", "MSR", "Primary"] if fw == "ovmf-x64" else ["Primary"])

                winpe_ui = root.find(
                    ".//u:component[@name='Microsoft-Windows-International-Core-WinPE']/u:SetupUILanguage/u:UILanguage",
                    UNATTEND_NS,
                )
                assert winpe_ui is not None
                self.assertEqual(winpe_ui.text, lang)

                tz_el = root.find(".//u:settings[@pass='specialize']//u:TimeZone", UNATTEND_NS)
                assert tz_el is not None
                self.assertEqual(tz_el.text, exp_tz)

                grp_el = root.find(".//u:LocalAccount/u:Group", UNATTEND_NS)
                assert grp_el is not None
                self.assertEqual(grp_el.text, "Administrators")

                # Build-driven <OOBE> assertions
                oobe = root.find(".//u:OOBE", UNATTEND_NS)
                assert oobe is not None
                oobe_tags = {child.tag.split("}")[-1] for child in oobe}
                if bld < 7600:
                    self.assertNotIn("HideWirelessSetupInOOBE", oobe_tags)
                else:
                    self.assertIn("HideWirelessSetupInOOBE", oobe_tags)
                if bld < 8102:
                    self.assertNotIn("HideOEMRegistrationScreen", oobe_tags)
                    self.assertNotIn("HideOnlineAccountScreens", oobe_tags)
                    self.assertNotIn("HideLocalAccountScreen", oobe_tags)
                    self.assertIn("NetworkLocation", oobe_tags)
                    self.assertIn("SkipMachineOOBE", oobe_tags)
                    self.assertIn("SkipUserOOBE", oobe_tags)
                elif bld < 10240:
                    self.assertIn("HideOEMRegistrationScreen", oobe_tags)
                    self.assertIn("HideOnlineAccountScreens", oobe_tags)
                    self.assertIn("HideLocalAccountScreen", oobe_tags)
                    self.assertIn("NetworkLocation", oobe_tags)
                    self.assertNotIn("SkipUserOOBE", oobe_tags)
                    self.assertNotIn("SkipMachineOOBE", oobe_tags)
                else:
                    self.assertIn("HideOEMRegistrationScreen", oobe_tags)
                    self.assertIn("HideOnlineAccountScreens", oobe_tags)
                    self.assertIn("HideLocalAccountScreen", oobe_tags)
                    self.assertNotIn("NetworkLocation", oobe_tags)
                    self.assertNotIn("SkipUserOOBE", oobe_tags)
                    self.assertNotIn("SkipMachineOOBE", oobe_tags)

                # Standard UEFI+TPM Win11 emits ZERO LabConfig bypasses; pre-Win11 never emits LabConfig
                self.assertNotIn(b"LabConfig", xml_bytes)
                self.assertNotIn(b"BypassTPMCheck", xml_bytes)
                self.assertNotIn(b"BypassCPUCheck", xml_bytes)

                # specialize stages express/tools as NT AUTHORITY\SYSTEM via stage-express.cmd
                spec_paths = [
                    el.text or ""
                    for el in root.findall(
                        ".//u:settings[@pass='specialize']//u:RunSynchronousCommand/u:Path",
                        UNATTEND_NS,
                    )
                ]
                self.assertTrue(
                    any("stage-express.cmd" in p for p in spec_paths),
                    f"Missing stage-express.cmd in specialize pass: {spec_paths}",
                )

                # FirstLogonCommands copies Express scripts locally before execution
                flc_el = root.find(".//u:FirstLogonCommands/u:SynchronousCommand/u:CommandLine", UNATTEND_NS)
                assert flc_el is not None and flc_el.text is not None
                self.assertIn(r"%SystemDrive%\vag\express\post-install.cmd", flc_el.text)
                self.assertNotIn(r"call %d:\express\post-install.cmd", flc_el.text)
                rui_el = root.find(".//u:FirstLogonCommands/u:SynchronousCommand/u:RequiresUserInput", UNATTEND_NS)
                if bld < 7600:
                    self.assertIsNone(rui_el, "Vista (<7600) MUST omit Win7-only RequiresUserInput")
                else:
                    self.assertIsNotNone(rui_el)
                    assert rui_el is not None
                    self.assertEqual(rui_el.text, "false")

    def test_product_key_channel_and_override(self) -> None:
        self.assertEqual(
            cli.resolve_product_key("vista", "ultimate", "Retail", 0, None, build=6002),
            "VMCB9-FDRV6-6CDQM-RV23K-RP8F7",
        )
        self.assertEqual(
            cli.resolve_product_key("vista", "business", "Retail", 0, None, build=6002),
            "4D2XH-PRBMM-8Q22B-K8BM3-MRW4W",
        )
        self.assertEqual(
            cli.resolve_product_key("vista", "business", "Volume", 1, None, build=6002),
            "YFKBB-PQJJV-G996G-VWGXY-2V3X8",
        )
        self.assertEqual(
            cli.resolve_product_key("vista", "enterprise", "Volume", 1, None, build=6002),
            "VKK3X-68KWM-X2YGT-QR4M6-4BWMV",
        )
        self.assertEqual(
            cli.resolve_product_key("vista", "ServerStandard", "Retail", 0, None, build=6002, is_server=True),
            "",
        )
        self.assertEqual(
            cli.resolve_product_key("longhorn", "ultimate", "Retail", 0, None, build=5270),
            "",
        )
        self.assertEqual(
            cli.resolve_product_key("win7", "ultimate", "Retail", 0, None, build=7601),
            "",
        )
        self.assertEqual(
            cli.resolve_product_key("win10", "professional", "Volume", 1, None, build=19045),
            "W269N-WFGWX-YVC9B-4J6C9-T83GX",
        )
        self.assertEqual(
            cli.resolve_product_key("win11", "professional", "Retail", 0, None, build=26100),
            "VK7JG-NPHTM-C97JM-9MPGT-3V66T",
        )
        self.assertEqual(
            cli.resolve_product_key("win7", "ultimate", "Retail", 0, "aaaaa-bbbbb-ccccc-ddddd-eeeee", build=7601),
            "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE",
        )

    def test_express_templates_encoding_and_continuous_build_guards(self) -> None:
        stage_bytes = (EXPRESS_DIR / "stage-express.cmd").read_bytes()
        post_bytes = (EXPRESS_DIR / "post-install.cmd").read_bytes()
        xp_bytes = (EXPRESS_DIR / "xp-post-install.cmd").read_bytes()
        for label, raw in (
            ("stage-express.cmd", stage_bytes),
            ("post-install.cmd", post_bytes),
            ("xp-post-install.cmd", xp_bytes),
        ):
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"{label} must not have BOM")
            text = raw.decode("ascii")
            self.assertIn("\r\n", text, f"{label} must use CRLF")
            self.assertEqual(text.replace("\r\n", ""), text.replace("\r\n", "").replace("\n", ""), f"{label} has bare LF")

        stage_text = stage_bytes.decode("ascii")
        self.assertIn('^<?xml version="1.0"?^>', stage_text)
        self.assertNotIn('encoding="UTF-8"', stage_text)
        self.assertIn("S-1-5-18", stage_text)
        self.assertNotIn("ServiceAccount", stage_text)
        self.assertIn("DisallowStartIfOnBatteries", stage_text)
        self.assertIn("LogonTrigger", stage_text)
        self.assertIn("VAGExpressPostInstall", stage_text)
        self.assertIn("SetupComplete.cmd", stage_text)
        self.assertIn("VAG_IN_SETUPCOMPLETE", stage_text)
        install_tools_bat = (TOOLS_DIR / "WinGuestTools" / "InstallTools.bat").read_text(encoding="ascii")
        self.assertIn('"*S-1-5-32-545:(OI)(CI)M"', install_tools_bat)
        self.assertNotIn('/grant *S-1-5-32-545:(OI)(CI)M', install_tools_bat)
        for label, text in (
            ("stage-express.cmd", stage_text),
            ("post-install.cmd", post_bytes.decode("ascii")),
            ("xp-post-install.cmd", xp_bytes.decode("ascii")),
        ):
            self.assertIn("echo [%DATE% %TIME%] !LOG_MSG!>>", text, f"{label} :log must expand !LOG_MSG! safely")
            for ln in text.splitlines():
                stripped = ln.strip()
                if stripped.lower().startswith("call :log "):
                    self.assertNotIn("|", stripped, f"{label} call :log contains unescaped pipe: {stripped}")
                    self.assertNotIn("->", stripped, f"{label} call :log contains redirect token: {stripped}")

        post_text = post_bytes.decode("ascii")
        self.assertIn("net session", post_text)
        self.assertIn("express.lock", post_text)
        self.assertIn("VAGExpressPostInstall", post_text)
        self.assertIn('if /I not "%MEDIA_TOOLS%"=="%TOOLS_DIR%"', post_text)
        self.assertIn("VAG_IN_SETUPCOMPLETE", post_text)
        self.assertIn("*S-1-5-32-544", post_text)
        self.assertIn("*S-1-5-18", post_text)
        self.assertIn("if %NT_BUILD_NUM% GEQ 9600", post_text)
        self.assertIn("/StartComponentCleanup /ResetBase", post_text)
        self.assertIn("else if %NT_BUILD_NUM% GEQ 9200", post_text)
        # Continuous build-driven driver routing (zero marketing-name whitelists)
        self.assertIn("else if %NT_BUILD_NUM% LSS 6000", post_text)
        self.assertIn("else if %NT_BUILD_NUM% LSS 7000", post_text)
        self.assertIn("else if %NT_BUILD_NUM% LSS 7850", post_text)
        self.assertIn(r"drivers\vista-%RUNTIME_ARCH%\viogpu3d.inf", post_text)
        self.assertIn(r"drivers\wddm-modern-%RUNTIME_ARCH%\viogpu3d.inf", post_text)
        self.assertNotIn('if /I "%VAG_GUEST%"=="vista"', post_text)
        self.assertIn(r'set "TOOLS_DIR=%VAG_ROOT%\tools"', post_text)
        self.assertNotIn(r'set "TOOLS_DIR=%MEDIA%\tools"', post_text)
        self.assertLess(post_text.index("install-harness.cmd"), post_text.index('call "%TOOLS_BAT%"'))

        xp_text_full = xp_bytes.decode("ascii")
        self.assertIn(r'set "LOCAL_EXPRESS=%VAG_ROOT%\express\"', xp_text_full)
        self.assertIn(r'call "%VAG_ROOT%\express\xp-post-install.cmd" "%MEDIA%"', xp_text_full)
        self.assertIn(r'set "TOOLS_DIR=%VAG_ROOT%\tools"', xp_text_full)
        self.assertNotIn(r'set "TOOLS_DIR=%MEDIA%\tools"', xp_text_full)
        self.assertIn("CurrentBuildNumber", xp_text_full)
        self.assertIn("vag-agent.exe", xp_text_full)
        self.assertIn("S-1-5-32-544", xp_text_full)
        self.assertIn("AutoAdminLogon", xp_text_full)
        self.assertIn("VAG_USERNAME", xp_text_full)
        self.assertLess(xp_text_full.index("install-harness-xp.cmd"), xp_text_full.index('"%TOOLS_DIR%\\Setup.exe"'))
        xp_exec_lines = "\n".join(
            line.strip().lower()
            for line in xp_text_full.splitlines()
            if line.strip() and not line.strip().lower().startswith("rem ")
        )
        for forbidden in ("bcdedit", "pnputil", "icacls", "dism.exe"):
            self.assertNotIn(forbidden, xp_exec_lines, f"XP script must not invoke {forbidden}")


class TestXPFAT12FloppyAndWinntSif(unittest.TestCase):
    def test_xp_nls_multilingual_parsing(self) -> None:
        for lcid, cp, exp_bcp47, exp_grp, pid, exp_chan in (
            ("0409", "1252", "en-US", "1", "76487270", "Volume"),
            ("0411", "932", "ja-JP", "1,7", "76481000", "Retail"),
            ("0407", "1252", "de-DE", "1", "76481OEM", "OEM"),
            ("0404", "950", "zh-TW", "1,9", "76481000", "Retail"),
        ):
            txt = (
                f"[SetupData]\r\nMajorVersion = 5\r\nMinorVersion = 1\r\nArchitecture = i386\r\n"
                f"[nls]\r\nAnsiCodepage = c_{cp}.nls,{cp}\r\n"
                f"UnicodeCasetable = l_intl.nls,{lcid}\r\nDefaultLayout = 0000{lcid}\r\n"
            ).encode("ascii")
            setupp = f"[Pid]\r\nPid={pid}\r\n".encode("ascii")
            meta = iso_inspect.parse_xp_metadata(txt, setupp, None, ["WIN51", "WIN51IP", "WIN51IP.SP3"])
            self.assertEqual(iso_inspect.XP_LCID_MAP[meta.lcid]["bcp47"], exp_bcp47)
            self.assertEqual(meta.language_group, exp_grp)
            self.assertEqual(meta.channel, exp_chan)
            self.assertEqual(meta.sp_level, 3)

    def test_winnt_sif_win2k_and_xp_and_fat12_macos_mount(self) -> None:
        # 1. Win2000 WINNT.SIF omits XP-only directives
        sif_w2k = cli.build_xp_winnt_sif(
            language_group="1",
            locale_hex="00000409",
            input_locale="0409:00000409",
            xp_timezone_index="085",
            full_name="User",
            computer_name="VAG-WIN2K",
            product_key=None,
            build=2195,
        ).decode("ascii")
        self.assertIn(r"TargetPath=\WINNT", sif_w2k)
        self.assertIn("AutoPartition=1", sif_w2k)
        self.assertIn("Repartition=No", sif_w2k)
        self.assertIn("FileSystem=ConvertNTFS", sif_w2k)
        self.assertNotIn("Repartition=Yes", sif_w2k)
        self.assertNotIn("AutomaticUpdates=no", sif_w2k)
        self.assertNotIn("UnattendSwitch", sif_w2k)

        # 2. XP FPP without key -> DefaultHide, no ProductKey
        sif_fpp = cli.build_xp_winnt_sif(
            language_group="1,10",
            locale_hex="00000804",
            input_locale="0804:00000804",
            xp_timezone_index="210",
            full_name="User",
            computer_name="VAG-WINXP",
            product_key=None,
            build=2600,
        )
        self.assertFalse(sif_fpp.startswith(b"\xef\xbb\xbf"))
        sif_text = sif_fpp.decode("ascii")
        self.assertNotIn("\n", sif_text.replace("\r\n", ""))
        self.assertIn("UnattendMode=DefaultHide", sif_text)
        self.assertIn("AutoPartition=1", sif_text)
        self.assertIn("Repartition=No", sif_text)
        self.assertIn("FileSystem=ConvertNTFS", sif_text)
        self.assertNotIn("Repartition=Yes", sif_text)
        self.assertNotIn("ProductKey=", sif_text)
        self.assertIn("LanguageGroup=1,10", sif_text)
        self.assertIn("TimeZone=210", sif_text)
        cmd0_lines = [ln.strip() for ln in sif_text.splitlines() if ln.strip().startswith("Command0=")]
        self.assertEqual(len(cmd0_lines), 1)
        cmd0_val = cmd0_lines[0].split("=", 1)[1].strip('"')
        self.assertLess(len(cmd0_val), 250, f"WINNT.SIF Command0 exceeds XP 260-char RunOnce limit: {len(cmd0_val)}")
        self.assertIn(r"%d:\express\xp-post-install.cmd %d:", cmd0_val)

        # 3. Build 1.44 MB FAT12 floppy with WINNT.SIF + multi-cluster extra file (> 3 KiB)
        extra_payload = bytes((i % 251) for i in range(3777))
        floppy_bytes = cli.build_fat12_floppy_bytes({"WINNT.SIF": sif_fpp, "EXTRA.BIN": extra_payload})
        self.assertEqual(len(floppy_bytes), 1474560)
        parsed = cli.read_fat12_floppy_files(floppy_bytes)
        self.assertEqual(parsed["WINNT.SIF"], sif_fpp)
        self.assertEqual(parsed["EXTRA.BIN"], extra_payload)

        # 4. Real macOS kernel msdos mount verification
        tmp_dir = Path(tempfile.mkdtemp(prefix="vag-test-cli-fat12-", dir="/tmp"))
        try:
            floppy_path = tmp_dir / "VAGExpressXP.img"
            floppy_path.write_bytes(floppy_bytes)
            with iso_inspect.mount_iso_readonly(floppy_path) as mnt:
                mnt_sif = iso_inspect.find_ci(mnt.mount_point, "WINNT.SIF")
                mnt_extra = iso_inspect.find_ci(mnt.mount_point, "EXTRA.BIN")
                assert mnt_sif is not None and mnt_extra is not None
                self.assertEqual(mnt_sif.read_bytes(), sif_fpp)
                self.assertEqual(mnt_extra.read_bytes(), extra_payload)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)


class TestHardwareGuardsAndAtomicOverwrite(unittest.TestCase):
    def test_chimeravm_bundle_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch.object(cli, "REPO_ROOT", Path(tmp)):
            build = Path(tmp) / "Source/Build"
            for location in ("Products", "WinAppKit"):
                with self.subTest(location=location):
                    app = build / location / "ChimeraVM.app"
                    binary = app / "Contents/MacOS/ChimeraVM"
                    runtime = app / "Contents/Resources/Runtime"
                    qemu_img = runtime / "bin/qemu-img"
                    iso = runtime / "VirtualAeroGlassTools.iso"
                    for path in (binary, qemu_img, iso):
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.touch()
                    self.assertEqual(cli.find_app_binary(), binary)
                    self.assertEqual(cli.find_app_binary(app), binary.resolve())
                    self.assertEqual(cli.find_app_binary(binary), binary.resolve())
                    self.assertEqual(cli.find_qemu_img(), qemu_img)
                    self.assertEqual(cli.find_default_guest_tools(), iso)
                    shutil.rmtree(app)

            upstream = build / "Virtual Aero Glass.app"
            binary = upstream / "Contents/MacOS/Virtual Aero Glass"
            binary.parent.mkdir(parents=True)
            binary.touch()
            self.assertEqual(cli.find_app_binary(upstream), binary.resolve())
            with self.assertRaises(FileNotFoundError):
                cli.find_app_binary(build / "missing.app")

    def test_build_launch_command_defaults_to_background(self) -> None:
        app_bin = Path("/Applications/ChimeraVM.app/Contents/MacOS/ChimeraVM")
        vm_path = Path("/tmp/Example.vintelmac")
        cmd_bg = cli.build_launch_command(app_bin, vm_path)
        self.assertIn("--background", cmd_bg)
        self.assertIn("--development-no-power-confirmation", cmd_bg)
        self.assertIn("--open-vm", cmd_bg)
        self.assertNotIn("--guest-diagnostics", cmd_bg)

        cmd_fg = cli.build_launch_command(app_bin, vm_path, foreground=True, diag_dir=Path("/tmp/diag-test"))
        self.assertNotIn("--background", cmd_fg)
        self.assertIn("--guest-diagnostics", cmd_fg)
        self.assertIn(str(Path("/tmp/diag-test").resolve()), cmd_fg)

    def test_x86_memory_hard_cap(self) -> None:
        cli.validate_memory_mib("x86", 2048)
        cli.validate_memory_mib("x86", 3072)
        cli.validate_memory_mib("x86", 3520)
        with self.assertRaises(ValueError):
            cli.validate_memory_mib("x86", 3584)
        with self.assertRaises(ValueError):
            cli.validate_memory_mib("x86", 4096)
        with self.assertRaises(ValueError):
            cli.validate_memory_mib("x86", 512)
        cli.validate_memory_mib("x64", 8192)

    def test_cli_capability_guards_and_disk_minimum_and_overwrite_safety(self) -> None:
        tmp_dir = Path(tempfile.mkdtemp(prefix="vag-test-cli-guard-", dir="/tmp"))
        try:
            # x86 RAM >= 3584 rejected
            r1 = _run_cli("create", "--guest", "win7", "--arch", "x86", "--memory", "4096", "--library", str(tmp_dir))
            self.assertNotEqual(r1.returncode, 0)
            self.assertIn("3584", r1.stderr)

            # Longhorn pre-reset 4074 on AHCI or Q35 rejected
            r2 = _run_cli("create", "--guest", "longhorn", "--arch", "x86", "--build", "6.0.4074", "--storage", "ahci", "--library", str(tmp_dir))
            self.assertNotEqual(r2.returncode, 0)
            self.assertIn("AHCI", r2.stderr)

            r2b = _run_cli("create", "--guest", "winxp", "--arch", "x64", "--build", "5.2.3790", "--chipset", "q35", "--library", str(tmp_dir))
            self.assertNotEqual(r2b.returncode, 0)
            self.assertIn("Q35", r2b.stderr)

            # Win8.0 (9200) on NVMe rejected (< 9431), but Win8.1 Preview (9431) & 6.4 TP (9841) allowed!
            r3 = _run_cli("create", "--guest", "win8", "--arch", "x64", "--build", "9200", "--storage", "nvme", "--library", str(tmp_dir))
            self.assertNotEqual(r3.returncode, 0)
            self.assertIn("9431", r3.stderr)

            # Disk < 8 GiB rejected (aligned with VIMMachine.m 8..2048)
            r4 = _run_cli("create", "--guest", "win2k", "--arch", "x86", "--disk-gb", "7", "--library", str(tmp_dir))
            self.assertNotEqual(r4.returncode, 0)
            self.assertIn("8..2048", r4.stderr)

            # x86 VRAM > 2048 MiB strictly rejected
            r5 = _run_cli("create", "--guest", "win7", "--arch", "x86", "--vram-mib", "4096", "--library", str(tmp_dir))
            self.assertNotEqual(r5.returncode, 0)
            self.assertIn("2048", r5.stderr)

            # Win7 RTM (7600) lacks has_virtiofs while Win7 SP1 (7601) has it
            self.assertFalse(cli.default_hardware_profile("win7", "x64", "6.1.7600").capabilities.has_virtiofs)
            self.assertTrue(cli.default_hardware_profile("win7", "x64", "6.1.7601").capabilities.has_virtiofs)

            if QEMU_IMG.is_file():
                # 8 GiB Win2k VM succeeds!
                r_ok = _run_cli("create", "--guest", "win2k", "--arch", "x86", "--disk-gb", "8", "--name", "GuardVM", "--library", str(tmp_dir), "--json")
                self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
                bundle = Path(json.loads(r_ok.stdout)["vm_bundle"])
                sentinel = bundle / "State" / "KEEP_ME.txt"
                sentinel.write_text("precious-user-data", encoding="utf-8")

                # Failed --overwrite (bad --qemu-img) MUST NOT delete existing GuardVM!
                r_fail = _run_cli(
                    "create",
                    "--guest",
                    "win2k",
                    "--arch",
                    "x86",
                    "--name",
                    "GuardVM",
                    "--library",
                    str(tmp_dir),
                    "--qemu-img",
                    str(tmp_dir / "nonexistent-qemu-img"),
                    "--overwrite",
                )
                self.assertNotEqual(r_fail.returncode, 0)
                self.assertTrue(sentinel.is_file(), "--overwrite destroyed existing VM before new stage succeeded!")
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "precious-user-data")

                # Valid --overwrite atomically replaces GuardVM with zero leftover .old dirs
                r_ov = _run_cli(
                    "create",
                    "--guest",
                    "winxp",
                    "--arch",
                    "x64",
                    "--name",
                    "GuardVM",
                    "--library",
                    str(tmp_dir),
                    "--overwrite",
                    "--json",
                )
                self.assertEqual(r_ov.returncode, 0, r_ov.stderr)
                self.assertFalse(sentinel.exists())
                new_pl = plistlib.loads((bundle / "Machine.plist").read_bytes())
                self.assertEqual(new_pl["Guest"], "winxp")
                self.assertEqual(new_pl["GuestArch"], "x64")
                self.assertEqual(new_pl["GuestBuild"], "3790")
                leftovers = [p for p in (tmp_dir / "Machines").iterdir() if p.name.endswith(".old")]
                self.assertEqual(leftovers, [])
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_nt5_prealigned_mbr_bytes_and_qcow2_creation(self) -> None:
        # 1. Capability gating: NT 5.x + pre-reset Longhorn (< 5219) require pre-aligned MBR; Vista+ do not.
        for guest, arch, ver, expected in (
            ("win2k", "x86", "5.0.2195", True),
            ("winxp", "x86", "5.1.2600", True),
            ("winxp", "x86", "5.2.3790", True),
            ("winxp", "x64", "5.2.3790", True),
            ("longhorn", "x86", "6.0.4074", True),
            ("longhorn", "x86", "6.0.5219", False),
            ("vista", "x64", "6.0.6002", False),
            ("win7", "x64", "6.1.7601", False),
            ("win81", "x64", "6.3.9600", False),
            ("win10", "x64", "10.0.19045", False),
            ("win11", "x64", "10.0.26100", False),
        ):
            caps = cli.default_hardware_profile(guest, arch, ver).capabilities
            self.assertEqual(
                cli.requires_prealigned_mbr(caps),
                expected,
                f"requires_prealigned_mbr mismatch for {guest} {arch} {ver}",
            )

        # 2. Exact 512-byte cylinder-clamped MBR + 4 KiB-aligned FAT32 layout across 1, 8, 32, 64, and 2048 GiB.
        with self.assertRaises(ValueError):
            cli.build_aligned_mbr_bytes(0)

        for disk_gib, exp_cnt, exp_spc, exp_end_chs in (
            (1, 2086400, 8, bytes((254, 61, 129))),
            (8, 16769808, 8, bytes((0xFE, 0xFF, 0xFF))),
            (32, 67101456, 32, bytes((0xFE, 0xFF, 0xFF))),
            (64, 134204960, 64, bytes((0xFE, 0xFF, 0xFF))),
            (2048, 4294959632, 64, bytes((0xFE, 0xFF, 0xFF))),
        ):
            lay = cli.compute_aligned_fat32_layout(disk_gib)
            self.assertEqual(lay.start_lba, 2048)
            self.assertEqual(lay.sector_count, exp_cnt)
            self.assertEqual(lay.sectors_per_cluster, exp_spc)
            self.assertEqual(lay.reserved_sectors, 32)
            self.assertEqual((lay.reserved_sectors + 2 * lay.fat_sectors) % 8, 0)
            self.assertGreaterEqual(lay.cluster_count, 65525)
            self.assertLessEqual(lay.cluster_count, 0x0FFFFFF4)
            self.assertLessEqual(lay.start_lba + lay.sector_count, (lay.total_sectors // 16065) * 16065)

            mbr = cli.build_aligned_mbr_bytes(disk_gib)
            self.assertEqual(len(mbr), 512)
            self.assertEqual(mbr[:446], b"\x00" * 446)
            self.assertEqual(mbr[462:510], b"\x00" * 48)
            self.assertEqual(mbr[510:512], b"\x55\xAA")
            status, s_h, s_s, s_c, ptype, e_h, e_s, e_c, start_lba, sector_count = struct.unpack_from(
                "<BBBBBBBBII", mbr, 446
            )
            self.assertEqual(status, 0x00)
            self.assertEqual(bytes((s_h, s_s, s_c)), bytes((32, 33, 0)))
            self.assertEqual(ptype, 0x0C)
            self.assertEqual(bytes((e_h, e_s, e_c)), exp_end_chs)
            self.assertEqual(start_lba, 2048)
            self.assertEqual(sector_count, exp_cnt)
            self.assertEqual(sector_count % 8, 0)
            self.assertLessEqual(start_lba + sector_count, 0xFFFFFFFF)

        # 2b. Validate real FAT32 filesystem integrity via macOS fsck_msdos -n on 8 GiB & 32 GiB raw disks.
        if sys.platform == "darwin" and Path("/sbin/fsck_msdos").is_file():
            tmp_fsck = Path(tempfile.mkdtemp(prefix="vag-test-fsck-fat32-", dir="/tmp"))
            try:
                for gib in (8, 32):
                    img = tmp_fsck / f"xp_{gib}g.img"
                    cli.write_aligned_fat32_seed_image(img, gib, full_size=True)
                    att = subprocess.check_output(
                        ["hdiutil", "attach", "-imagekey", "diskimage-class=CRawDiskImage", "-nomount", str(img)],
                        text=True,
                        stderr=subprocess.DEVNULL,
                    )
                    dev_whole = None
                    dev_slice = None
                    for line in att.splitlines():
                        parts = line.split()
                        if not parts:
                            continue
                        if parts[0].endswith("s1"):
                            dev_slice = parts[0]
                        elif dev_whole is None and parts[0].startswith("/dev/disk"):
                            dev_whole = parts[0]
                    try:
                        self.assertIsNotNone(dev_slice, f"Missing MBR s1 slice for {gib}G: {att}")
                        fsck = subprocess.run(["/sbin/fsck_msdos", "-n", dev_slice], capture_output=True, text=True)
                        self.assertEqual(
                            fsck.returncode,
                            0,
                            f"fsck_msdos -n failed on {gib}G FAT32 disk: {fsck.stdout}\n{fsck.stderr}",
                        )
                    finally:
                        if dev_whole:
                            subprocess.run(["hdiutil", "detach", "-force", dev_whole], capture_output=True)
            finally:
                shutil.rmtree(tmp_fsck, ignore_errors=True)

        if not QEMU_IMG.is_file():
            return

        # 3. End-to-end QCOW2 verification via qemu-img: XP gets LBA 2048 FAT32 volume, Vista+ stays blank.
        tmp_dir = Path(tempfile.mkdtemp(prefix="vag-test-cli-mbr-", dir="/tmp"))
        try:
            r_xp = _run_cli(
                "create",
                "--guest", "winxp",
                "--arch", "x86",
                "--disk-gb", "32",
                "--extended-l2",
                "--name", "Aligned XP",
                "--library", str(tmp_dir),
                "--json",
            )
            self.assertEqual(r_xp.returncode, 0, r_xp.stderr)
            xp_bundle = Path(json.loads(r_xp.stdout)["vm_bundle"])
            xp_disk = xp_bundle / "Disks" / "System.qcow2"
            self.assertFalse((xp_bundle / "Disks" / ".mbr.raw").exists())
            xp_info = json.loads(
                subprocess.check_output([str(QEMU_IMG), "info", "--output=json", str(xp_disk)], text=True)
            )
            self.assertEqual(xp_info["virtual-size"], 32 * 1024 * 1024 * 1024)
            self.assertLess(xp_info["actual-size"], 2 * 1024 * 1024)
            self.assertTrue(xp_info["format-specific"]["data"]["extended-l2"])

            lay32 = cli.compute_aligned_fat32_layout(32)
            expected_seed = tmp_dir / "expected_32g.raw"
            cli.write_aligned_fat32_seed_image(expected_seed, 32)
            seed_bytes = expected_seed.read_bytes()
            xp_head = tmp_dir / "xp_head.bin"
            subprocess.run(
                [
                    str(QEMU_IMG), "dd", "-f", "qcow2",
                    f"if={xp_disk}", f"of={xp_head}",
                    "bs=512", f"count={lay32.fat2_lba + 1}",
                ],
                check=True,
                capture_output=True,
            )
            self.assertEqual(xp_head.read_bytes(), seed_bytes)

            r_vista = _run_cli(
                "create",
                "--guest", "vista",
                "--arch", "x64",
                "--disk-gb", "32",
                "--name", "Blank Vista",
                "--library", str(tmp_dir),
                "--json",
            )
            self.assertEqual(r_vista.returncode, 0, r_vista.stderr)
            vista_bundle = Path(json.loads(r_vista.stdout)["vm_bundle"])
            vista_disk = vista_bundle / "Disks" / "System.qcow2"
            vista_sec0 = tmp_dir / "vista_sec0.bin"
            subprocess.run(
                [str(QEMU_IMG), "dd", "-f", "qcow2", f"if={vista_disk}", f"of={vista_sec0}", "bs=512", "count=1"],
                check=True,
                capture_output=True,
            )
            self.assertEqual(vista_sec0.read_bytes(), b"\x00" * 512)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)


@unittest.skipUnless(QEMU_IMG.is_file(), "Build qemu-img under Source/Build/QEMU-arm64 or qemu-win-appkit")
class TestSyntheticLifecycleNoExternalISOs(unittest.TestCase):
    """End-to-end VM create, Express ISO build, and qemu-img Golden Base lifecycle without external ISOs."""

    def test_create_express_iso_and_golden_base_lifecycle(self) -> None:
        tmp_lib = Path(tempfile.mkdtemp(prefix="vag-test-cli-synth-", dir="/tmp"))
        try:
            r_cr = _run_cli(
                "create",
                "--guest",
                "win7",
                "--arch",
                "x64",
                "--name",
                "Synth Win7 x64",
                "--library",
                str(tmp_lib),
                "--json",
            )
            self.assertEqual(r_cr.returncode, 0, f"synthetic create failed: {r_cr.stderr}")
            cr_out = json.loads(r_cr.stdout)
            bundle = Path(cr_out["vm_bundle"])
            plist = plistlib.loads((bundle / "Machine.plist").read_bytes())
            self.assertEqual(plist["Guest"], "win7")
            self.assertEqual(plist["GuestArch"], "x64")
            self.assertEqual(plist["GuestBuild"], "7601")
            self.assertEqual(plist["GuestVersion"], "6.1.7601")
            self.assertEqual(plist["WindowsGPU"], "neptune")
            self.assertEqual(plist["StorageBus"], "ahci")
            self.assertEqual(plist["FirmwareSource"], "seabios")

            # Synthetic Win10 x64 ISO WITH efi/boot/bootx64.efi defaults to ovmf-x64 + GPT;
            # WITHOUT bootx64.efi defaults to seabios + MBR; explicit --firmware seabios overrides UEFI ISO.
            win10_wim = _make_minimal_wim_bytes(
                "<WIM><IMAGE INDEX='1'><NAME>Windows 10 Pro</NAME>"
                "<WINDOWS><ARCH>9</ARCH><EDITIONID>Professional</EDITIONID>"
                "<VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>19045</BUILD><SPBUILD>0</SPBUILD></VERSION>"
                "<LANGUAGES><LANGUAGE>en-US</LANGUAGE><DEFAULT>en-US</DEFAULT></LANGUAGES>"
                "</WINDOWS></IMAGE></WIM>"
            )
            uefi_src = tmp_lib / "win10-uefi-src"
            (uefi_src / "sources").mkdir(parents=True)
            (uefi_src / "efi" / "boot").mkdir(parents=True)
            (uefi_src / "sources" / "install.wim").write_bytes(win10_wim)
            (uefi_src / "efi" / "boot" / "bootx64.efi").write_bytes(b"MZ")
            uefi_iso = tmp_lib / "win10-uefi.iso"
            _make_iso_from_dir(uefi_src, uefi_iso)

            bios_src = tmp_lib / "win10-bios-src"
            (bios_src / "sources").mkdir(parents=True)
            (bios_src / "sources" / "install.wim").write_bytes(win10_wim)
            bios_iso = tmp_lib / "win10-bios.iso"
            _make_iso_from_dir(bios_src, bios_iso)

            r_w10_uefi = _run_cli(
                "create", "--iso", str(uefi_iso), "--name", "Synth Win10 Default UEFI",
                "--library", str(tmp_lib), "--guest-tools", "skip", "--json",
            )
            self.assertEqual(r_w10_uefi.returncode, 0, r_w10_uefi.stderr)
            w10_uefi_out = json.loads(r_w10_uefi.stdout)
            self.assertEqual(w10_uefi_out["machine_plist"]["FirmwareSource"], "ovmf-x64")
            self.assertEqual(w10_uefi_out["machine_plist"]["StorageBus"], "nvme")
            with iso_inspect.mount_iso_readonly(Path(w10_uefi_out["vm_bundle"]) / "State" / "VAGExpressSetup.iso") as mnt:
                axml_u = iso_inspect.find_ci(mnt.mount_point, "Autounattend.xml")
                assert axml_u is not None
                raw_u = axml_u.read_bytes()
                self.assertIn(b"<Type>EFI</Type>", raw_u)
                self.assertIn(b"<PartitionID>3</PartitionID>", raw_u)

            r_w10_pc_override = _run_cli(
                "create", "--iso", str(bios_iso), "--name", "Synth Win10 PC Override",
                "--library", str(tmp_lib), "--chipset", "pc", "--guest-tools", "skip", "--json",
            )
            self.assertEqual(r_w10_pc_override.returncode, 0, r_w10_pc_override.stderr)
            w10_pc_pl = json.loads(r_w10_pc_override.stdout)["machine_plist"]
            self.assertEqual(w10_pc_pl["MachineChipset"], "pc")
            self.assertEqual(w10_pc_pl["StorageBus"], "ahci")

            r_w10_bios_override = _run_cli(
                "create", "--iso", str(uefi_iso), "--name", "Synth Win10 BIOS Override",
                "--library", str(tmp_lib), "--firmware", "seabios", "--guest-tools", "skip", "--json",
            )
            self.assertEqual(r_w10_bios_override.returncode, 0, r_w10_bios_override.stderr)
            self.assertEqual(json.loads(r_w10_bios_override.stdout)["machine_plist"]["FirmwareSource"], "seabios")

            r_w10_no_efi = _run_cli(
                "create", "--iso", str(bios_iso), "--name", "Synth Win10 Legacy ISO",
                "--library", str(tmp_lib), "--guest-tools", "skip", "--json",
            )
            self.assertEqual(r_w10_no_efi.returncode, 0, r_w10_no_efi.stderr)
            self.assertEqual(json.loads(r_w10_no_efi.stdout)["machine_plist"]["FirmwareSource"], "seabios")

            axml = cli.build_autounattend_xml(
                guest="win7",
                arch="x64",
                image_index=4,
                winpe_lang="en-US",
                install_lang="en-US",
                input_locale="0409:00000409",
                system_locale="en-US",
                user_locale="en-US",
                windows_timezone="UTC",
                username="User",
                password="",
                computer_name="VAG-SYNTH",
                product_key="",
                firmware="seabios",
                build=7601,
            )
            express_iso = bundle / "State" / "VAGExpressSetup.iso"
            cli.build_express_setup_iso(
                output_iso=express_iso,
                guest="win7",
                arch="x64",
                build="7601",
                installer_kind="wim",
                autounattend_bytes=axml,
                guest_tools_mode="skip",
                guest_tools_source=None,
                with_harness=False,
                harness_dir=None,
                driver_dir=None,
                compact_os="off",
                cleanup_dism=False,
                auto_reboot=True,
            )
            with iso_inspect.mount_iso_readonly(express_iso) as mnt:
                self.assertIsNotNone(iso_inspect.find_ci(mnt.mount_point, "VAG_EXPRESS.TAG"))
                self.assertIsNotNone(iso_inspect.find_ci(mnt.mount_point, "Autounattend.xml"))
                self.assertIsNotNone(iso_inspect.find_ci(mnt.mount_point, "express", "post-install.cmd"))

            r_seal = _run_cli("seal-base", str(bundle), "--base-name", "synth-win7-x64", "--convert-vm-to-overlay", "--json")
            self.assertEqual(r_seal.returncode, 0, f"seal-base failed: {r_seal.stderr}")
            base_path = Path(json.loads(r_seal.stdout)["base_path"])
            self.assertEqual(base_path.stat().st_mode & 0o777, 0o444)

            r_clone = _run_cli("clone", "--base", str(base_path), "--name", "Synth Overlay", "--library", str(tmp_lib), "--json")
            self.assertEqual(r_clone.returncode, 0, f"clone failed: {r_clone.stderr}")
            clone_bundle = Path(json.loads(r_clone.stdout)["vm_bundle"])
            self.assertEqual(json.loads(r_clone.stdout)["backing_file_relative"], "../../../Bases/synth-win7-x64.base.qcow2")

            r_reset = _run_cli("reset-overlay", str(clone_bundle), "--json")
            self.assertEqual(r_reset.returncode, 0, f"reset-overlay failed: {r_reset.stderr}")
            self.assertTrue(json.loads(r_reset.stdout)["extended_l2"])
        finally:
            for root, _dirs, files in os.walk(tmp_lib):
                for fname in files:
                    try:
                        os.chmod(Path(root) / fname, 0o644)
                    except OSError:
                        pass
            shutil.rmtree(tmp_lib, ignore_errors=True)


@unittest.skipUnless(
    REAL_ISO_DIR is not None and REAL_ISO_DIR.is_dir(),
    "Set VAG_INSTALLERS_DIR to a local Windows ISO library to run real-ISO integration tests",
)
class TestRealISOsGenericAndOptionalZh14Snapshot(unittest.TestCase):
    def test_inspect_real_isos_generic(self) -> None:
        """Language- and count-agnostic inspection over arbitrary contributor ISO collections."""
        assert REAL_ISO_DIR is not None
        all_isos = sorted(REAL_ISO_DIR.rglob("*.iso"))
        self.assertGreaterEqual(len(all_isos), 1, f"No .iso files found under {REAL_ISO_DIR}")

        arm64_isos = []
        for iso in all_isos:
            with self.subTest(iso=iso.name):
                res = iso_inspect.inspect_iso(iso)
                self.assertTrue(bool(res.guest))
                self.assertIn(res.arch, ("x86", "x64", "arm64", "arm", "ia64"))
                self.assertTrue(res.build.isdigit(), f"Non-numeric build {res.build!r}")
                self.assertTrue(bool(res.default_language))
                self.assertTrue(bool(res.winpe_default_language))
                if res.arch == "arm64":
                    arm64_isos.append(iso)
                    self.assertFalse(res.supported)
                    self.assertEqual(res.unsupported_reason, "ARM64_NOT_SUPPORTED_ON_X86_EMULATOR")
                else:
                    self.assertTrue(res.supported, f"x86/x64 ISO {iso.name} must not be blocked!")
                    self.assertIn(res.support_tier, ("supported", "experimental", "best-effort"))
                    if res.installer_kind == "wim":
                        self.assertGreaterEqual(len(res.images), 1)
                        self.assertIsNotNone(res.recommended_index)
                        self.assertTrue(bool(res.recommended_sku))
                    elif res.installer_kind == "xp":
                        assert res.xp is not None
                        self.assertTrue(bool(res.xp.lcid))
                        self.assertTrue(bool(res.xp.language_group))

        if arm64_isos:
            arm64_iso = arm64_isos[0]
            r_ins = _run_cli("inspect", str(arm64_iso), "--json")
            self.assertEqual(r_ins.returncode, 1)
            payload = json.loads(r_ins.stdout)
            self.assertFalse(payload["supported"])
            self.assertEqual(payload["unsupported_reason"], "ARM64_NOT_SUPPORTED_ON_X86_EMULATOR")

            tmp_block = Path(tempfile.mkdtemp(prefix="vag-test-cli-arm64-", dir="/tmp"))
            try:
                r_cr = _run_cli("create", "--iso", str(arm64_iso), "--library", str(tmp_block))
                self.assertNotEqual(r_cr.returncode, 0)
                self.assertIn("ARM64_NOT_SUPPORTED_ON_X86_EMULATOR", r_cr.stderr)
            finally:
                shutil.rmtree(tmp_block, ignore_errors=True)

    def test_batch_and_lifecycle_real_isos_generic(self) -> None:
        """Language- and count-agnostic batch creation, Express ISO verify, and qemu-img lifecycle."""
        assert REAL_ISO_DIR is not None
        self.assertTrue(QEMU_IMG.is_file(), f"Missing built-in qemu-img at {QEMU_IMG}")
        tmp_lib = Path(tempfile.mkdtemp(prefix="vag-test-cli-lib-", dir="/tmp"))
        try:
            r_batch = _run_cli(
                "batch",
                "--iso-dir",
                str(REAL_ISO_DIR),
                "--library",
                str(tmp_lib),
                "--guest-tools",
                "auto",
                "--json",
            )
            self.assertEqual(r_batch.returncode, 0, f"batch failed: {r_batch.stderr}")
            summary = json.loads(r_batch.stdout)
            self.assertEqual(len(summary["created"]) + len(summary["skipped"]), summary["total_isos"])
            self.assertGreaterEqual(len(summary["created"]), 1, "Expected at least 1 supported x86/x64 Windows ISO")

            seen_ssh = set()
            seen_smb = set()
            by_key = {}

            for item in summary["created"]:
                bundle = Path(item["vm_bundle"])
                self.assertTrue(bundle.is_dir())
                plist = plistlib.loads((bundle / "Machine.plist").read_bytes())
                key = (plist["Guest"], plist["GuestArch"], plist["GuestBuild"])
                by_key[key] = (bundle, plist)

                self.assertEqual(plist["FormatVersion"], 1)
                self.assertEqual(plist["InstallState"], "express-installing")
                self.assertEqual(plist["Disk"], "Disks/System.qcow2")
                self.assertEqual(plist["ExpressSetupISO"], "State/VAGExpressSetup.iso")
                self.assertTrue(bool(plist.get("GuestVersion")))
                self.assertTrue((bundle / "Disks" / "System.qcow2").is_file())
                self.assertTrue((bundle / "State" / "VAGExpressSetup.iso").is_file())
                self.assertNotIn(plist["SSHPort"], seen_ssh)
                self.assertNotIn(plist["FileSharingPort"], seen_smb)
                self.assertNotEqual(plist["SSHPort"], plist["FileSharingPort"])
                seen_ssh.add(plist["SSHPort"])
                seen_smb.add(plist["FileSharingPort"])
                if plist["GuestArch"] == "x86":
                    self.assertLess(plist["MemoryMiB"], 3584)

                if int(plist["GuestBuild"]) < 5219:
                    self.assertEqual(plist["MachineChipset"], "pc")
                    self.assertEqual(plist["StorageBus"], "ide")
                    self.assertEqual(plist["NetworkAdapter"], "rtl8139")
                    self.assertEqual(plist["AudioDevice"], "ac97")
                    self.assertEqual(plist["ExpressFloppy"], "State/VAGExpressXP.img")
                    xp_floppy = bundle / "State" / "VAGExpressXP.img"
                    self.assertEqual(xp_floppy.stat().st_size, 1474560)
                    xp_files = cli.read_fat12_floppy_files(xp_floppy.read_bytes())
                    self.assertIn("WINNT.SIF", xp_files)
                    sif_real = xp_files["WINNT.SIF"].decode("ascii")
                    cmd0_real = [ln.strip() for ln in sif_real.splitlines() if ln.strip().startswith("Command0=")][0]
                    self.assertLess(len(cmd0_real.split("=", 1)[1].strip('"')), 250)
                    self.assertIn(r"%d:\express\xp-post-install.cmd %d:", sif_real)

            sample_bundles = []
            for (g, _a, _b), (bnd, pl) in by_key.items():
                if int(pl["GuestBuild"]) < 5219:
                    sample_bundles.append((bnd, pl))
                    break
            for (g, _a, _b), (bnd, pl) in by_key.items():
                if int(pl["GuestBuild"]) >= 5219:
                    sample_bundles.append((bnd, pl))
                    break
            for bnd, pl in sample_bundles:
                with iso_inspect.mount_iso_readonly(bnd / "State" / "VAGExpressSetup.iso") as mnt:
                    self.assertIsNotNone(iso_inspect.find_ci(mnt.mount_point, "VAG_EXPRESS.TAG"))
                    self.assertIsNotNone(iso_inspect.find_ci(mnt.mount_point, "express", "express.cfg"))
                    if int(pl["GuestBuild"]) < 5219:
                        self.assertIsNone(iso_inspect.find_ci(mnt.mount_point, "Autounattend.xml"))
                        self.assertIsNotNone(iso_inspect.find_ci(mnt.mount_point, "express", "xp-post-install.cmd"))
                    else:
                        axml = iso_inspect.find_ci(mnt.mount_point, "Autounattend.xml")
                        assert axml is not None
                        raw_xml = axml.read_bytes()
                        self.assertFalse(raw_xml.startswith(b"\xef\xbb\xbf"))
                        self.assertIn(b"/IMAGE/INDEX", raw_xml)
                        if int(pl["GuestBuild"]) < 8102:
                            self.assertNotIn(b"HideOnlineAccountScreens", raw_xml)
                        self.assertIsNotNone(iso_inspect.find_ci(mnt.mount_point, "express", "post-install.cmd"))

            efi_x64_iso = None
            for item in summary["created"]:
                pl = item["machine_plist"]
                if int(pl["GuestBuild"]) >= 9431 and pl["GuestArch"] == "x64":
                    efi_x64_iso = Path(pl["OpticalMedia"])
                    break
            if efi_x64_iso is not None:
                r_uefi = _run_cli(
                    "create",
                    "--iso",
                    str(efi_x64_iso),
                    "--name",
                    "Generic UEFI NVMe Check",
                    "--library",
                    str(tmp_lib),
                    "--firmware",
                    "ovmf-x64",
                    "--storage",
                    "nvme",
                    "--guest-tools",
                    "skip",
                    "--json",
                )
                self.assertEqual(r_uefi.returncode, 0, f"UEFI create failed: {r_uefi.stderr}")
                uefi_out = json.loads(r_uefi.stdout)
                self.assertEqual(uefi_out["machine_plist"]["FirmwareSource"], "ovmf-x64")
                self.assertEqual(uefi_out["machine_plist"]["StorageBus"], "nvme")
                with iso_inspect.mount_iso_readonly(Path(uefi_out["vm_bundle"]) / "State" / "VAGExpressSetup.iso") as mnt:
                    axml = iso_inspect.find_ci(mnt.mount_point, "Autounattend.xml")
                    assert axml is not None
                    raw_xml = axml.read_bytes()
                    self.assertIn(b"<Type>EFI</Type>", raw_xml)
                    self.assertIn(b"<Type>MSR</Type>", raw_xml)
                    self.assertIn(b"<PartitionID>3</PartitionID>", raw_xml)

            first_bundle = Path(summary["created"][0]["vm_bundle"])
            first_pl = summary["created"][0]["machine_plist"]

            r_refuse = _run_cli("reset-overlay", str(first_bundle))
            self.assertNotEqual(r_refuse.returncode, 0)
            self.assertIn("standalone", r_refuse.stderr.lower())

            r_seal = _run_cli(
                "seal-base",
                str(first_bundle),
                "--base-name",
                "generic-real-clean",
                "--convert-vm-to-overlay",
                "--json",
            )
            self.assertEqual(r_seal.returncode, 0, f"seal-base failed: {r_seal.stderr}")
            seal_out = json.loads(r_seal.stdout)
            base_path = Path(seal_out["base_path"])
            self.assertEqual(base_path.stat().st_mode & 0o777, 0o444)
            base_info = json.loads(
                subprocess.check_output([str(QEMU_IMG), "info", "--output=json", str(base_path)], text=True)
            )
            self.assertEqual(base_info["format-specific"]["data"]["compression-type"], "zlib")

            expected_rel_backing = "../../../Bases/generic-real-clean.base.qcow2"
            src_ov_info = json.loads(
                subprocess.check_output(
                    [str(QEMU_IMG), "info", "--output=json", str(first_bundle / "Disks" / "System.qcow2")],
                    text=True,
                )
            )
            self.assertEqual(src_ov_info["backing-filename"], expected_rel_backing)
            self.assertTrue(src_ov_info["format-specific"]["data"]["extended-l2"])

            r_clone = _run_cli(
                "clone",
                "--base",
                str(base_path),
                "--name",
                "Generic Overlay Clone",
                "--library",
                str(tmp_lib),
                "--json",
            )
            self.assertEqual(r_clone.returncode, 0, f"clone failed: {r_clone.stderr}")
            clone_out = json.loads(r_clone.stdout)
            clone_bundle = Path(clone_out["vm_bundle"])
            clone_plist = plistlib.loads((clone_bundle / "Machine.plist").read_bytes())
            self.assertEqual(clone_plist["InstallState"], "installed")
            self.assertNotEqual(clone_plist["Identifier"], first_pl["Identifier"])
            self.assertNotIn(clone_plist["SSHPort"], seen_ssh)
            self.assertNotIn("ExpressSetupISO", clone_plist)
            self.assertEqual(clone_out["backing_file_relative"], expected_rel_backing)

            clone_disk = clone_bundle / "Disks" / "System.qcow2"
            old_inode = clone_disk.stat().st_ino
            r_reset = _run_cli("reset-overlay", str(clone_bundle), "--json")
            self.assertEqual(r_reset.returncode, 0, f"reset-overlay failed: {r_reset.stderr}")
            self.assertNotEqual(clone_disk.stat().st_ino, old_inode)
            after_plist = plistlib.loads((clone_bundle / "Machine.plist").read_bytes())
            self.assertEqual(after_plist["Identifier"], clone_plist["Identifier"])
            self.assertEqual(after_plist["SSHPort"], clone_plist["SSHPort"])
            self.assertEqual(after_plist["FileSharingPort"], clone_plist["FileSharingPort"])

            if ASSERT_ZH14:
                self.assertEqual(summary["total_isos"], 14)
                self.assertEqual(len(summary["created"]), 13)
                self.assertEqual(len(summary["skipped"]), 1)
                self.assertEqual(summary["skipped"][0]["reason"], "ARM64_NOT_SUPPORTED_ON_X86_EMULATOR")
                self.assertEqual(len(by_key), 13)
        finally:
            for root, _dirs, files in os.walk(tmp_lib):
                for fname in files:
                    try:
                        os.chmod(Path(root) / fname, 0o644)
                    except OSError:
                        pass
            shutil.rmtree(tmp_lib, ignore_errors=True)

    @unittest.skipUnless(
        ASSERT_ZH14,
        "Set VAG_INSTALLERS_ASSERT_ZH14=1 to run the strict 14-ISO zh-CN MSDN snapshot assertions",
    )
    def test_assert_zh14_msdn_snapshot(self) -> None:
        assert REAL_ISO_DIR is not None
        expected = [
            ("windows_11_consumer_editions_version_26h1", "win11", "arm64", "28000", "26H1", 3, "professional", "zh-CN", False, "ARM64_NOT_SUPPORTED_ON_X86_EMULATOR"),
            ("zh-hans_windows_xp_professional_with_service_pack_3_x86", "winxp", "x86", "2600", "SP3", None, "professional", "zh-CN", True, ""),
            ("vista_with_sp2_x86", "vista", "x86", "6002", "SP2", 4, "ultimate", "zh-CN", True, ""),
            ("vista_with_sp2_x64", "vista", "x64", "6002", "SP2", 4, "ultimate", "zh-CN", True, ""),
            ("windows_7_ultimate_with_sp1_x86", "win7", "x86", "7601", "SP1", 5, "ultimate", "zh-CN", True, ""),
            ("windows_7_ultimate_with_sp1_x64", "win7", "x64", "7601", "SP1", 4, "ultimate", "zh-CN", True, ""),
            ("windows_8_x86_dvd", "win8", "x86", "9200", "RTM", 1, "professional", "zh-CN", True, ""),
            ("windows_8_x64_dvd", "win8", "x64", "9200", "RTM", 1, "professional", "zh-CN", True, ""),
            ("windows_8.1_with_update_x86", "win81", "x86", "9600", "Update", 1, "professional", "zh-CN", True, ""),
            ("windows_8.1_with_update_x64", "win81", "x64", "9600", "Update", 1, "professional", "zh-CN", True, ""),
            ("windows_10_multiple_editions_x86", "win10", "x86", "10240", "1507", 1, "professional", "zh-CN", True, ""),
            ("windows_10_multiple_editions_x64", "win10", "x64", "10240", "1507", 1, "professional", "zh-CN", True, ""),
            ("windows_10_consumer_editions_version_22h2_updated_oct_2025_x86", "win10", "x86", "19045", "22H2", 4, "professional", "zh-CN", True, ""),
            ("windows_10_consumer_editions_version_22h2_updated_oct_2025_x64", "win10", "x64", "19045", "22H2", 4, "professional", "zh-CN", True, ""),
        ]
        all_isos = sorted(REAL_ISO_DIR.rglob("*.iso"))
        self.assertEqual(len(all_isos), 14, f"Expected 14 ISOs, found {len(all_isos)}")

        for substr, guest, arch, build, rel, idx, sku, lang, sup, reason in expected:
            iso = _find_real_iso(substr)
            with self.subTest(iso=iso.name):
                res = iso_inspect.inspect_iso(iso)
                self.assertEqual(res.guest, guest)
                self.assertEqual(res.arch, arch)
                self.assertEqual(res.build, build)
                self.assertEqual(res.release_label, rel)
                self.assertEqual(res.recommended_index, idx)
                self.assertEqual(res.recommended_sku, sku)
                self.assertEqual(res.default_language, lang)
                self.assertEqual(res.winpe_default_language, lang)
                self.assertEqual(res.supported, sup)
                self.assertEqual(res.unsupported_reason, reason)
                if guest == "winxp":
                    assert res.xp is not None
                    self.assertEqual(res.xp.channel, "Retail")
                    self.assertEqual(res.xp.pid, "76481000")
                    self.assertEqual(res.xp.lcid, "0804")
                    self.assertEqual(res.xp.language_group, "1,10")
                    self.assertIn("WIN51IP.SP3", res.xp.win51_tags)
                if guest == "vista":
                    rec_img = res.get_image()
                    assert rec_img is not None
                    self.assertEqual(rec_img.edition_id, "")
                    self.assertEqual(rec_img.flags, "ULTIMATE")
                if guest == "win7":
                    assert res.ei_cfg is not None
                    self.assertEqual(res.ei_cfg.edition_id, "Ultimate")
                    self.assertEqual(res.ei_cfg.channel, "Retail")
                    self.assertEqual(res.ei_cfg.vl, 0)


if __name__ == "__main__":
    unittest.main()
