#!/usr/bin/env python3
"""Zero-dependency macOS native universal Windows ISO fingerprint inspector.

Recognizes virtually any x86/x64 Windows ISO without filename heuristics or
third-party tools — from Windows 2000 (5.0.2195), Whistler/XP (RTM/SP1/SP2/SP3,
x86 & x64), Server 2003 (5.2.3790), Longhorn (pre-reset 3683..4093 & post-reset
5048..5840), Vista, Win7, Win8 (DP/CP/RP/RTM), Win8.1 (Preview/RTM/Update),
2014 Technical Preview (6.4.9841..9888), Win10 (TP/1507..22H2), Windows Server,
and Windows 11 (21996..28000+ and any future NT build), including dual-arch AIO
ISOs (`x64/sources/` + `x86/sources/`).

Only CPU architectures incompatible with the x86/x64 emulator (e.g. ARM64,
IA64, ARM32) are blocked (`supported=False`); all x86/x64 Windows ISOs are
accepted with an explicit `support_tier` (`supported` | `experimental` |
`best-effort`) and honest advisories.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Dict, Iterator, List, Optional, Sequence, Tuple
import xml.etree.ElementTree as ET


WIM_MAGIC = b"MSWIM\x00\x00\x00"
WIM_HEADER_SIZE = 208
MAX_WIM_XML_BYTES = 64 * 1024 * 1024

WIM_ARCH_MAP: Dict[int, str] = {
    0: "x86",
    5: "arm",
    6: "ia64",
    9: "x64",
    12: "arm64",
}

PE_MACHINE_ARCH_MAP: Dict[int, str] = {
    0x014C: "x86",
    0x8664: "x64",
    0xAA64: "arm64",
    0x01C4: "arm",
    0x0200: "ia64",
}

SKU_PREFERENCE_ORDER: Tuple[str, ...] = (
    # Desktop SKUs first (preferred on mixed consumer ISOs)
    "ultimate",
    "professional",
    "enterprise",
    "homepremium",
    "core",
    "business",
    "education",
    "homebasic",
    "starter",
    # Server SKUs (Desktop Experience preferred over Server Core)
    "serverstandard",
    "serverdatacenter",
    "serverenterprise",
    "serverweb",
    "serverstandardcore",
    "serverdatacentercore",
)

WIN8_PREVIEW_LABELS: Dict[int, str] = {
    8102: "Developer Preview",
    8250: "Consumer Preview",
    8400: "Release Preview",
}

WIN10_RELEASE_MAP: Dict[int, str] = {
    10240: "1507",
    10586: "1511",
    14393: "1607",
    15063: "1703",
    16299: "1709",
    17134: "1803",
    17763: "1809",
    18362: "1903",
    18363: "1909",
    19041: "2004",
    19042: "20H2",
    19043: "21H1",
    19044: "21H2",
    19045: "22H2",
}

WIN11_RELEASE_MAP: Dict[int, str] = {
    22000: "21H2",
    22621: "22H2",
    22631: "23H2",
    26100: "24H2",
    26200: "25H2",
    26300: "26H2",
    28000: "26H1",
}

# Authoritative mapping from 4-hex LCID (from TXTSETUP.SIF [nls]) to BCP-47
# and Windows NT 5.x RegionalSettings fields.
XP_LCID_MAP: Dict[str, Dict[str, str]] = {
    "0409": {
        "bcp47": "en-US",
        "language_group": "1",
        "locale_hex": "00000409",
        "input_locale": "0409:00000409",
    },
    "0809": {
        "bcp47": "en-GB",
        "language_group": "1",
        "locale_hex": "00000809",
        "input_locale": "0809:00000809",
    },
    "0804": {
        "bcp47": "zh-CN",
        "language_group": "1,10",
        "locale_hex": "00000804",
        "input_locale": "0804:00000804",
    },
    "0404": {
        "bcp47": "zh-TW",
        "language_group": "1,9",
        "locale_hex": "00000404",
        "input_locale": "0404:00000404",
    },
    "0c04": {
        "bcp47": "zh-HK",
        "language_group": "1,9",
        "locale_hex": "00000c04",
        "input_locale": "0c04:00000409",
    },
    "0411": {
        "bcp47": "ja-JP",
        "language_group": "1,7",
        "locale_hex": "00000411",
        "input_locale": "0411:e0010411",
    },
    "0407": {
        "bcp47": "de-DE",
        "language_group": "1",
        "locale_hex": "00000407",
        "input_locale": "0407:00000407",
    },
    "040c": {
        "bcp47": "fr-FR",
        "language_group": "1",
        "locale_hex": "0000040c",
        "input_locale": "040c:0000040c",
    },
    "0412": {
        "bcp47": "ko-KR",
        "language_group": "1,8",
        "locale_hex": "00000412",
        "input_locale": "0412:e0010412",
    },
    "0c0a": {
        "bcp47": "es-ES",
        "language_group": "1",
        "locale_hex": "00000c0a",
        "input_locale": "0c0a:0000040a",
    },
    "040a": {
        "bcp47": "es-ES",
        "language_group": "1",
        "locale_hex": "0000040a",
        "input_locale": "040a:0000040a",
    },
    "0410": {
        "bcp47": "it-IT",
        "language_group": "1",
        "locale_hex": "00000410",
        "input_locale": "0410:00000410",
    },
    "0419": {
        "bcp47": "ru-RU",
        "language_group": "1,5",
        "locale_hex": "00000419",
        "input_locale": "0419:00000419",
    },
    "0416": {
        "bcp47": "pt-BR",
        "language_group": "1",
        "locale_hex": "00000416",
        "input_locale": "0416:00000416",
    },
}

XP_CODEPAGE_FALLBACK_LCID: Dict[str, str] = {
    "936": "0804",
    "950": "0404",
    "932": "0411",
    "949": "0412",
    "1251": "0419",
    "1252": "0409",
}

RELEASE_ALIASES: Dict[str, Tuple[int, int, int]] = {
    "win2k": (5, 0, 2195),
    "2000": (5, 0, 2195),
    "xp": (5, 1, 2600),
    "winxp": (5, 1, 2600),
    "sp3": (5, 1, 2600),
    "xp64": (5, 2, 3790),
    "2003": (5, 2, 3790),
    "win2003": (5, 2, 3790),
    "longhorn": (6, 0, 4074),
    "vista": (6, 0, 6002),
    "sp2": (6, 0, 6002),
    "win7": (6, 1, 7601),
    "sp1": (6, 1, 7601),
    "win8": (6, 2, 9200),
    "8.0": (6, 2, 9200),
    "win81": (6, 3, 9600),
    "8.1": (6, 3, 9600),
    "1507": (10, 0, 10240),
    "th1": (10, 0, 10240),
    "1511": (10, 0, 10586),
    "1607": (10, 0, 14393),
    "1703": (10, 0, 15063),
    "1709": (10, 0, 16299),
    "1803": (10, 0, 17134),
    "1809": (10, 0, 17763),
    "rs5": (10, 0, 17763),
    "1903": (10, 0, 18362),
    "1909": (10, 0, 18363),
    "2004": (10, 0, 19041),
    "20h2": (10, 0, 19042),
    "21h1": (10, 0, 19043),
    "21h2": (10, 0, 22000),
    "22h2": (10, 0, 19045),
    "23h2": (10, 0, 22631),
    "24h2": (10, 0, 26100),
    "25h2": (10, 0, 26200),
    "26h2": (10, 0, 26300),
    "26h1": (10, 0, 28000),
}

GUEST_DEFAULT_NT_VERSION: Dict[str, Tuple[int, int, int]] = {
    "win2k": (5, 0, 2195),
    "winxp": (5, 1, 2600),
    "longhorn": (6, 0, 4074),
    "vista": (6, 0, 6002),
    "win7": (6, 1, 7601),
    "win8": (6, 2, 9200),
    "win81": (6, 3, 9600),
    "win10": (10, 0, 19045),
    "win11": (10, 0, 26100),
    "windows": (10, 0, 19045),
}


class ISOInspectError(RuntimeError):
    """Raised when an ISO cannot be mounted or parsed."""


@dataclass(frozen=True, order=True)
class NTVersion:
    major: int
    minor: int
    build: int
    revision: int = 0

    def dotted(self) -> str:
        if self.revision:
            return f"{self.major}.{self.minor}.{self.build}.{self.revision}"
        return f"{self.major}.{self.minor}.{self.build}"

    def short_dotted(self) -> str:
        return f"{self.major}.{self.minor}.{self.build}"


@dataclass(frozen=True)
class WindowsClassification:
    guest: str  # win2k|winxp|longhorn|vista|win7|win8|win81|win10|win11|windows
    release_label: str
    is_preview: bool
    is_server: bool
    support_tier: str  # supported | experimental | best-effort
    requires_ovmf_tpm: bool = False
    advisories: Tuple[str, ...] = ()


@dataclass
class MountedISO:
    mount_point: Path
    dev_entry: str
    volume_name: str
    filesystem_type: str


@dataclass
class PEVersionInfo:
    arch: str
    major: int
    minor: int
    build: int
    revision: int


@dataclass
class WIMImageInfo:
    index: int
    name: str
    display_name: str
    description: str
    arch: str
    edition_id: str
    flags: str
    sku_id: str
    installation_type: str
    major: int
    minor: int
    build: int
    sp_build: int
    sp_level: int
    version: str
    guest: str
    release_label: str
    is_preview: bool = False
    is_server: bool = False
    languages: List[str] = field(default_factory=list)
    default_language: str = ""
    total_bytes: int = 0
    hardlink_bytes: int = 0
    source_image_path: str = ""

    @property
    def net_bytes(self) -> int:
        return max(0, self.total_bytes - self.hardlink_bytes)


@dataclass
class EiCfgInfo:
    edition_id: str = ""
    channel: str = ""
    vl: Optional[int] = None


@dataclass
class XPMetadata:
    major: int = 5
    minor: int = 1
    build: int = 0
    sp_level: int = 0
    architecture: str = "i386"
    sku_id: str = "professional"
    product_name: str = "Windows"
    localization: str = ""
    is_server: bool = False
    pid: str = ""
    channel: str = "Unknown"  # Retail | Volume | OEM | Unknown
    ansi_codepage: str = ""
    oem_codepage: str = ""
    unicode_casetable: str = ""
    default_layout: str = ""
    lcid: str = "0409"
    language_group: str = "1"
    locale_hex: str = "00000409"
    input_locale: str = "0409:00000409"
    win51_tags: List[str] = field(default_factory=list)


@dataclass
class ISOInspectionResult:
    iso_path: str
    iso_size_bytes: int
    volume_name: str
    filesystem_type: str
    installer_kind: str  # "wim" | "xp" | "pe-fallback"
    guest: str
    arch: str
    build: str  # pure numeric build string e.g. "2195", "2600", "4074", "9841", "26100"
    version: str  # full dotted e.g. "10.0.19045.6456", "6.4.9841.0"
    nt_major: int
    nt_minor: int
    release_label: str
    default_language: str
    languages: List[str]
    winpe_default_language: str
    winpe_languages: List[str]
    recommended_index: Optional[int]
    recommended_sku: str
    recommended_display_name: str
    supported: bool
    support_tier: str = "supported"  # supported | experimental | best-effort | unsupported
    is_preview: bool = False
    is_server: bool = False
    available_arches: List[str] = field(default_factory=list)
    unsupported_reason: str = ""
    unsupported_message: str = ""
    requires_ovmf_tpm: bool = False
    advisories: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    install_image_path: str = ""
    install_image_format: str = ""  # "wim" | "esd" | "swm" | "i386" | "pe"
    wim_version: int = 0
    has_efi_boot_x64: bool = False
    has_efi_boot_ia32: bool = False
    ei_cfg: Optional[EiCfgInfo] = None
    lang_ini_languages: List[str] = field(default_factory=list)
    images: List[WIMImageInfo] = field(default_factory=list)
    xp: Optional[XPMetadata] = None

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)

    def get_image(self, index: Optional[int] = None) -> Optional[WIMImageInfo]:
        target = index if index is not None else self.recommended_index
        if target is None:
            return None
        for image in self.images:
            if image.index == target and (
                not self.install_image_path
                or not image.source_image_path
                or image.source_image_path == self.install_image_path
            ):
                return image
        for image in self.images:
            if image.index == target:
                return image
        return None


def infer_major_minor_from_build(build: int, guest_hint: str = "") -> Tuple[int, int]:
    """Continuously infer NT (major, minor) from a bare build number."""
    gh = guest_hint.strip().lower()
    if build <= 0:
        if gh in GUEST_DEFAULT_NT_VERSION:
            maj, mn, _ = GUEST_DEFAULT_NT_VERSION[gh]
            return maj, mn
        return 10, 0
    if build < 2200:
        return 5, 0
    if build <= 2600:
        return 5, 1
    if build <= 3790:
        if gh == "longhorn" and build >= 3683:
            return 6, 0
        return 5, 2
    if build <= 6003:
        return 6, 0
    if build < 7850:
        return 6, 1
    if build <= 9200:
        return 6, 2
    if build <= 9600:
        return 6, 3
    if build < 9900:
        return 6, 4
    return 10, 0


def parse_nt_version(
    raw: Optional[str],
    guest_hint: str = "",
    arch_hint: str = "",
) -> NTVersion:
    """Parse dotted NT version ('6.0.4074', '6.4.9841', '10.0.22621.3007'), bare build, or alias."""
    gh = guest_hint.strip().lower()
    ah = arch_hint.strip().lower()
    s = (raw or "").strip()

    if not s:
        if gh == "winxp" and ah == "x64":
            return NTVersion(5, 2, 3790)
        maj, mn, bld = GUEST_DEFAULT_NT_VERSION.get(gh, (10, 0, 19045))
        return NTVersion(maj, mn, bld)

    low = s.lower()
    if low == "21h2" and gh == "win10":
        return NTVersion(10, 0, 19044)
    if low == "22h2" and gh == "win11":
        return NTVersion(10, 0, 22621)
    if low in RELEASE_ALIASES:
        maj, mn, bld = RELEASE_ALIASES[low]
        return NTVersion(maj, mn, bld)

    # Dotted numeric version: major.minor[.build[.revision]]
    m = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?$", s)
    if m:
        maj = int(m.group(1))
        mn = int(m.group(2))
        if m.group(3) is not None:
            bld = int(m.group(3))
            rev = int(m.group(4)) if m.group(4) is not None else 0
            return NTVersion(maj, mn, bld, rev)
        # Two-component version like "6.4" or "5.2"
        default_builds = {
            (5, 0): 2195,
            (5, 1): 2600,
            (5, 2): 3790,
            (6, 0): 6002,
            (6, 1): 7601,
            (6, 2): 9200,
            (6, 3): 9600,
            (6, 4): 9841,
            (10, 0): 26100 if gh == "win11" else 19045,
        }
        return NTVersion(maj, mn, default_builds.get((maj, mn), 0))

    # Pure integer build number
    if s.isdigit():
        bld = int(s)
        maj, mn = infer_major_minor_from_build(bld, gh)
        return NTVersion(maj, mn, bld)

    raise ValueError(f"Unrecognized Windows NT version or build: {raw!r}")


def _detect_server_sku(installation_type: str, sku_id: str, name: str) -> bool:
    it = installation_type.strip().lower()
    if "server" in it:
        return True
    s = sku_id.strip().lower()
    if s.startswith("server") or "server" in name.lower():
        return True
    return False


def classify_windows_version(
    major: int,
    minor: int,
    build: int,
    *,
    sp_level: int = 0,
    sp_build: int = 0,
    arch: str = "x64",
    is_server: bool = False,
) -> WindowsClassification:
    """Continuously classify any NT (major, minor, build) without narrow whitelists."""
    advisories: List[str] = []

    if major == 5 and minor == 0:
        is_preview = build < 2195
        if is_preview:
            label = f"Preview ({build})"
        else:
            label = f"SP{sp_level}" if sp_level > 0 else "RTM"
            if is_server:
                label = f"Server {label}"
        advisories.append("Windows 2000 (NT 5.0) is best-effort: uses PIIX3 IDE, RTL8139, AC97, and standard VGA.")
        return WindowsClassification("win2k", label, is_preview, is_server, "best-effort", False, tuple(advisories))

    if major == 5 and minor == 1:
        is_preview = build < 2600
        if is_preview:
            label = f"Whistler Preview ({build})"
            tier = "best-effort"
            advisories.append("Windows Whistler preview build is best-effort.")
        else:
            label = f"SP{sp_level}" if sp_level > 0 else "RTM"
            tier = "supported" if (arch == "x86" and sp_level >= 3 and not is_server) else "experimental"
            if tier != "supported":
                advisories.append(f"Windows XP {label} ({arch}) is experimental; primary XP target is SP3 x86.")
        return WindowsClassification("winxp", label, is_preview, is_server, tier, False, tuple(advisories))

    if major == 5 and minor == 2:
        is_preview = build < 3790
        sp_str = f"SP{sp_level}" if sp_level > 0 else "RTM"
        if is_server:
            label = f"Server 2003 Preview ({build})" if is_preview else f"Server 2003 {sp_str}"
            advisories.append("Windows Server 2003 (NT 5.2) is best-effort; uses PIIX3 IDE + RTL8139 + AC97.")
            return WindowsClassification("windows", label, is_preview, True, "best-effort", False, tuple(advisories))
        label = f"x64 Preview ({build})" if is_preview else f"x64 {sp_str}"
        advisories.append("Windows XP Professional x64 Edition (NT 5.2.3790) is experimental.")
        return WindowsClassification("winxp", label, is_preview, False, "experimental", False, tuple(advisories))

    if major == 6 and minor == 0:
        if build < 5048:
            advisories.append(
                f"Longhorn pre-reset build {build} uses NT 5.x-era PIIX3 IDE + RTL8139 + AC97 hardware profile (best-effort)."
            )
            return WindowsClassification("longhorn", f"Pre-Reset ({build})", True, is_server, "best-effort", False, tuple(advisories))
        if build < 6000:
            advisories.append(
                f"Longhorn post-reset / Vista beta build {build} is best-effort (AHCI + E1000 + USB Audio)."
            )
            return WindowsClassification("longhorn", f"Post-Reset ({build})", True, is_server, "best-effort", False, tuple(advisories))
        sp_str = f"SP{sp_level}" if sp_level > 0 else ("SP2" if build >= 6002 else ("SP1" if build >= 6001 else "RTM"))
        label = f"Server 2008 {sp_str}" if is_server else sp_str
        tier = "supported" if (not is_server and build >= 6002) else "experimental"
        if is_server:
            advisories.append("Windows Server 2008 is experimental.")
        return WindowsClassification("vista", label, False, is_server, tier, False, tuple(advisories))

    if major == 6 and minor == 1:
        is_preview = build < 7600
        if is_preview:
            label = f"Preview ({build})"
            tier = "experimental"
            advisories.append(f"Windows 7 pre-RTM build {build} is experimental.")
        else:
            sp_str = f"SP{sp_level}" if sp_level > 0 else ("SP1" if build >= 7601 else "RTM")
            label = f"Server 2008 R2 {sp_str}" if is_server else sp_str
            tier = "supported" if not is_server else "experimental"
        return WindowsClassification("win7", label, is_preview, is_server, tier, False, tuple(advisories))

    if major == 6 and minor == 2:
        is_preview = build < 9200
        if is_preview:
            label = WIN8_PREVIEW_LABELS.get(build, f"Preview ({build})")
            tier = "experimental"
            advisories.append(f"Windows 8 pre-RTM build {build} ({label}) is experimental.")
        else:
            label = "Server 2012" if is_server else "RTM"
            tier = "supported" if not is_server else "experimental"
        return WindowsClassification("win8", label, is_preview, is_server, tier, False, tuple(advisories))

    if major == 6 and minor == 3:
        is_preview = build < 9600
        if is_preview:
            label = f"Preview ({build})"
            tier = "experimental"
            advisories.append(f"Windows 8.1 preview build {build} is experimental.")
        else:
            label = "Server 2012 R2" if is_server else ("Update" if sp_build >= 17000 else "RTM")
            tier = "supported" if not is_server else "experimental"
        return WindowsClassification("win81", label, is_preview, is_server, tier, False, tuple(advisories))

    if major == 6 and minor == 4:
        # 2014 Windows Technical Preview (builds 9841..9888 used NT 6.4 before 10.0)
        label = f"Technical Preview (6.4.{build})"
        advisories.append("2014 Windows Technical Preview (NT 6.4) is experimental; uses Win8.1/10-era Q35/xHCI/e1000e profile.")
        return WindowsClassification("win10", label, True, is_server, "experimental", False, tuple(advisories))

    if major == 10 and minor == 0:
        if build < 10240:
            label = f"Technical Preview ({build})"
            advisories.append(f"2015 Windows 10 Technical Preview build {build} is experimental.")
            return WindowsClassification("win10", label, True, is_server, "experimental", False, tuple(advisories))
        if build < 21996:
            base_lbl = WIN10_RELEASE_MAP.get(build, str(build))
            if is_server:
                srv_map = {14393: "Server 2016", 17763: "Server 2019", 20348: "Server 2022"}
                label = srv_map.get(build, f"Server ({build})")
                tier = "experimental"
            else:
                label = base_lbl
                tier = "supported"
            return WindowsClassification("win10", label, False, is_server, tier, False, tuple(advisories))
        # Windows 11 (21996 leak, 22000 21H2, ..., 26100 24H2, 26300 26H2, 28000 26H1, and any future build!)
        is_preview = build < 22000
        if is_server:
            label = "Server 2025" if build == 26100 else f"Server ({build})"
            tier = "experimental"
        elif is_preview:
            label = f"Preview ({build})"
            tier = "experimental"
            advisories.append(f"Windows 11 pre-release build {build} is experimental.")
        else:
            label = WIN11_RELEASE_MAP.get(build, str(build))
            tier = "supported"
        return WindowsClassification("win11", label, is_preview, is_server, tier, True, tuple(advisories))

    # Any future Windows major version (> 10) or exotic NT version
    label = f"{major}.{minor}.{build}"
    advisories.append(f"Unrecognized/future NT version {label}; using modern Windows hardware profile (best-effort).")
    return WindowsClassification("windows", label, False, is_server, "best-effort", major >= 10, tuple(advisories))


def classify_nt_version(
    major: int,
    minor: int,
    build: int,
    sp_level: int = 0,
    sp_build: int = 0,
) -> Tuple[str, str]:
    """Backwards-compatible wrapper returning (guest, release_label)."""
    cls = classify_windows_version(major, minor, build, sp_level=sp_level, sp_build=sp_build)
    return cls.guest, cls.release_label


def find_ci(root: Path, *parts: str) -> Optional[Path]:
    """Resolve a relative path inside a mounted ISO case-insensitively."""
    current = root
    for part in parts:
        direct = current / part
        if direct.exists():
            current = direct
            continue
        if not current.is_dir():
            return None
        want = part.lower()
        match = None
        try:
            for entry in current.iterdir():
                if entry.name.lower() == want:
                    match = entry
                    break
        except OSError:
            return None
        if match is None:
            return None
        current = match
    return current


def _whole_disk_device(dev_entry: str) -> str:
    dev = dev_entry.strip()
    if dev.startswith("/dev/"):
        dev = dev[len("/dev/"):]
    return re.sub(r"s\d+$", "", dev)


def _extract_mount_entity(plist_data: Dict[str, object], fallback_mp: Path) -> Tuple[str, Path, str, str]:
    entities = plist_data.get("system-entities")
    if not isinstance(entities, list) or not entities:
        raise ISOInspectError("Disk attach plist contained no system-entities")
    chosen = None
    dev_entry = ""
    for item in entities:
        if not isinstance(item, dict):
            continue
        if not dev_entry and isinstance(item.get("dev-entry"), str):
            dev_entry = item["dev-entry"]
        if item.get("mount-point"):
            chosen = item
            break
    if chosen is None:
        chosen = entities[0] if isinstance(entities[0], dict) else {}
    if isinstance(chosen.get("dev-entry"), str) and chosen["dev-entry"]:
        dev_entry = chosen["dev-entry"]
    mp_str = chosen.get("mount-point")
    mp = Path(mp_str) if isinstance(mp_str, str) and mp_str else fallback_mp
    vol_name = str(chosen.get("volume-name") or "")
    fs_type = str(chosen.get("filesystem-type") or chosen.get("filesystem-name") or "")
    return _whole_disk_device(dev_entry), mp, vol_name, fs_type


def _detach_iso(dev_entry: str, mount_point: Path) -> None:
    """Best-effort strict detach ensuring no orphan disk or mount remains."""
    detached = False
    if dev_entry:
        try:
            res = subprocess.run(
                ["diskutil", "eject", dev_entry],
                capture_output=True,
                text=True,
                timeout=20,
            )
            if res.returncode == 0:
                detached = True
        except (OSError, subprocess.SubprocessError):
            pass
    if not detached and dev_entry:
        for extra in ([], ["-force"]):
            try:
                res = subprocess.run(
                    ["hdiutil", "detach", *extra, f"/dev/{dev_entry}"],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                if res.returncode == 0:
                    detached = True
                    break
            except (OSError, subprocess.SubprocessError):
                pass
    if mount_point.exists() and os.path.ismount(str(mount_point)):
        for detach_cmd in (
            ["diskutil", "eject", str(mount_point)],
            ["hdiutil", "detach", "-force", str(mount_point)],
            ["diskutil", "unmount", "force", str(mount_point)],
        ):
            try:
                res = subprocess.run(detach_cmd, capture_output=True, text=True, timeout=20)
                if res.returncode == 0 and not os.path.ismount(str(mount_point)):
                    break
            except (OSError, subprocess.SubprocessError):
                pass


@contextmanager
def mount_iso_readonly(iso_path: Path) -> Iterator[MountedISO]:
    """Mount an ISO/img read-only with nobrowse, guaranteeing clean detach on exit."""
    resolved = iso_path.expanduser().resolve()
    if not resolved.is_file():
        raise ISOInspectError(f"ISO file not found: {resolved}")

    tmp_parent = Path(tempfile.mkdtemp(prefix="vag-iso-mnt-"))
    mount_point = tmp_parent / "mnt"
    dev_entry = ""
    actual_mp = mount_point
    try:
        cmd = [
            "diskutil",
            "image",
            "attach",
            "--plist",
            "--readOnly",
            "--mountOptions",
            "nobrowse",
            "--mountPoint",
            str(mount_point),
            str(resolved),
        ]
        res = subprocess.run(cmd, capture_output=True, timeout=60)
        if res.returncode != 0:
            mount_point.mkdir(parents=True, exist_ok=True)
            fallback_cmd = [
                "hdiutil",
                "attach",
                "-plist",
                "-readonly",
                "-nobrowse",
                "-noverify",
                "-mountpoint",
                str(mount_point),
                str(resolved),
            ]
            res2 = subprocess.run(fallback_cmd, capture_output=True, timeout=60)
            if res2.returncode != 0:
                err1 = res.stderr.decode("utf-8", errors="replace").strip()
                err2 = res2.stderr.decode("utf-8", errors="replace").strip()
                raise ISOInspectError(
                    f"Failed to mount ISO {resolved}: diskutil=({err1}); hdiutil=({err2})"
                )
            plist_raw = res2.stdout
        else:
            plist_raw = res.stdout

        try:
            plist_data = plistlib.loads(plist_raw)
        except Exception as exc:
            raise ISOInspectError(f"Failed to parse mount plist for {resolved}: {exc}") from exc

        dev_entry, actual_mp, vol_name, fs_type = _extract_mount_entity(plist_data, mount_point)
        if not actual_mp.is_dir():
            raise ISOInspectError(f"ISO attached ({dev_entry}) but mount point missing: {actual_mp}")

        yield MountedISO(
            mount_point=actual_mp,
            dev_entry=dev_entry,
            volume_name=vol_name,
            filesystem_type=fs_type,
        )
    finally:
        if dev_entry or actual_mp.exists():
            _detach_iso(dev_entry, actual_mp)
        if not os.path.ismount(str(actual_mp)):
            shutil.rmtree(tmp_parent, ignore_errors=True)


def _pread_exact(fd: int, size: int, offset: int) -> bytes:
    chunks: List[bytes] = []
    remaining = size
    pos = offset
    while remaining > 0:
        data = os.pread(fd, remaining, pos)
        if not data:
            raise ISOInspectError(
                f"Unexpected EOF during pread (needed {size} bytes at offset {offset}, got {size - remaining})"
            )
        chunks.append(data)
        remaining -= len(data)
        pos += len(data)
    return b"".join(chunks)


def read_wim_xml_bytes(wim_path: Path) -> Tuple[int, bytes]:
    """Read the uncompressed UTF-16LE XML manifest from a WIM/ESD/SWM via pread()."""
    fd = os.open(str(wim_path), os.O_RDONLY)
    try:
        hdr = _pread_exact(fd, WIM_HEADER_SIZE, 0)
        if hdr[:8] != WIM_MAGIC:
            raise ISOInspectError(f"Invalid WIM/ESD magic in {wim_path}: {hdr[:8]!r}")
        header_size, wim_version = struct.unpack_from("<II", hdr, 8)
        if header_size < WIM_HEADER_SIZE:
            raise ISOInspectError(f"Legacy/unsupported WIM header size {header_size} in {wim_path}")
        size_and_flags, xml_offset, _orig_size = struct.unpack_from("<QQQ", hdr, 72)
        xml_size = size_and_flags & 0x00FFFFFFFFFFFFFF
        if xml_size == 0 or xml_size > MAX_WIM_XML_BYTES:
            raise ISOInspectError(
                f"Invalid WIM XML resource size {xml_size} at offset {xml_offset} in {wim_path}"
            )
        xml_bytes = _pread_exact(fd, xml_size, xml_offset)
        return wim_version, xml_bytes
    finally:
        os.close(fd)


# --- Zero-Dependency PE VS_FIXEDFILEINFO Version Resource Parser ---

def _rva_to_offset(rva: int, sections: Sequence[Tuple[int, int, int, int]]) -> Optional[int]:
    for vaddr, vsize, raw_ptr, raw_size in sections:
        span = max(vsize, raw_size)
        if vaddr <= rva < vaddr + span:
            off = raw_ptr + (rva - vaddr)
            return off if off < raw_ptr + raw_size else None
    return None


def parse_pe_version_info_bytes(data: bytes) -> Optional[PEVersionInfo]:
    """Extract PE COFF architecture and RT_VERSION VS_FIXEDFILEINFO from raw PE bytes."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return None
    machine, num_sections = struct.unpack_from("<HH", data, e_lfanew + 4)
    opt_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    arch = PE_MACHINE_ARCH_MAP.get(machine, f"unknown-0x{machine:04x}")

    opt_off = e_lfanew + 24
    if opt_off + opt_size > len(data) or opt_size < 112:
        return None
    opt_magic = struct.unpack_from("<H", data, opt_off)[0]
    if opt_magic == 0x10B:  # PE32
        dd_off = opt_off + 96
        num_rva_off = opt_off + 92
    elif opt_magic == 0x20B:  # PE32+
        dd_off = opt_off + 112
        num_rva_off = opt_off + 108
    else:
        return None

    if num_rva_off + 4 > len(data):
        return None
    num_rva = struct.unpack_from("<I", data, num_rva_off)[0]
    if num_rva <= 2 or dd_off + 24 > len(data):
        return None
    rsrc_rva, rsrc_size = struct.unpack_from("<II", data, dd_off + 16)
    if rsrc_rva == 0 or rsrc_size == 0:
        return None

    sec_off = opt_off + opt_size
    sections: List[Tuple[int, int, int, int]] = []
    for i in range(num_sections):
        pos = sec_off + i * 40
        if pos + 40 > len(data):
            break
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, pos + 8)
        sections.append((vaddr, vsize, raw_ptr, raw_size))

    rsrc_base = _rva_to_offset(rsrc_rva, sections)
    if rsrc_base is None:
        return None

    def _walk_dir(dir_off: int, target_id: Optional[int]) -> Optional[Tuple[bool, int]]:
        if dir_off + 16 > len(data):
            return None
        num_named, num_id = struct.unpack_from("<HH", data, dir_off + 12)
        total = num_named + num_id
        for idx in range(total):
            ent_off = dir_off + 16 + idx * 8
            if ent_off + 8 > len(data):
                break
            name_or_id, offset_to_data = struct.unpack_from("<II", data, ent_off)
            is_dir = bool(offset_to_data & 0x80000000)
            rel_off = offset_to_data & 0x7FFFFFFF
            if target_id is None:
                return is_dir, rsrc_base + rel_off
            if not (name_or_id & 0x80000000) and name_or_id == target_id:
                return is_dir, rsrc_base + rel_off
        return None

    # Level 1: RT_VERSION (id=16) -> Level 2: first name/id -> Level 3: first language -> DataEntry
    lvl1 = _walk_dir(rsrc_base, 16)
    if not lvl1 or not lvl1[0]:
        return None
    lvl2 = _walk_dir(lvl1[1], None)
    if not lvl2 or not lvl2[0]:
        return None
    lvl3 = _walk_dir(lvl2[1], None)
    if not lvl3 or lvl3[0]:
        return None

    data_entry_off = lvl3[1]
    if data_entry_off + 16 > len(data):
        return None
    blob_rva, blob_size = struct.unpack_from("<II", data, data_entry_off)
    blob_off = _rva_to_offset(blob_rva, sections)
    if blob_off is None or blob_off + blob_size > len(data):
        return None
    blob = data[blob_off : blob_off + blob_size]
    sig_pos = blob.find(b"\xbd\x04\xef\xfe")  # VS_FIXEDFILEINFO signature 0xFEEF04BD
    if sig_pos < 0 or sig_pos + 16 > len(blob):
        return None
    # struct VS_FIXEDFILEINFO: dwSignature(0), dwStrucVersion(4), dwFileVersionMS(8), dwFileVersionLS(12)
    ver_ms, ver_ls = struct.unpack_from("<II", blob, sig_pos + 8)
    major = (ver_ms >> 16) & 0xFFFF
    minor = ver_ms & 0xFFFF
    build = (ver_ls >> 16) & 0xFFFF
    revision = ver_ls & 0xFFFF
    if major == 0 and build == 0:
        return None
    return PEVersionInfo(arch=arch, major=major, minor=minor, build=build, revision=revision)


def read_pe_version_info(pe_path: Path, max_bytes: int = 32 * 1024 * 1024) -> Optional[PEVersionInfo]:
    """Read PE architecture and VS_FIXEDFILEINFO safely from disk."""
    try:
        st = pe_path.stat()
        if st.st_size <= 0 or st.st_size > max_bytes:
            return None
        return parse_pe_version_info_bytes(pe_path.read_bytes())
    except OSError:
        return None


def _xml_text(elem: Optional[ET.Element], path: str) -> str:
    if elem is None:
        return ""
    child = elem.find(path)
    if child is None or child.text is None:
        return ""
    return child.text.strip()


def _xml_int(elem: Optional[ET.Element], path: str, default: int = 0) -> int:
    raw = _xml_text(elem, path)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def parse_wim_xml_bytes(xml_bytes: bytes, source_image_path: str = "") -> List[WIMImageInfo]:
    """Parse UTF-16LE (or UTF-8) WIM XML bytes into structured WIMImageInfo entries."""
    if xml_bytes.startswith(b"\xff\xfe"):
        xml_text = xml_bytes.decode("utf-16-le").lstrip("\ufeff")
    elif xml_bytes.startswith(b"\xfe\xff"):
        xml_text = xml_bytes.decode("utf-16-be").lstrip("\ufeff")
    elif b"\x00" in xml_bytes[:64]:
        xml_text = xml_bytes.decode("utf-16-le").lstrip("\ufeff")
    else:
        xml_text = xml_bytes.decode("utf-8").lstrip("\ufeff")
    xml_text = xml_text.rstrip("\x00").strip()
    root = ET.fromstring(xml_text)

    images: List[WIMImageInfo] = []
    for img in root.findall("IMAGE"):
        idx_raw = img.attrib.get("INDEX", "0")
        try:
            index = int(idx_raw)
        except ValueError:
            continue
        name = _xml_text(img, "NAME")
        display_name = _xml_text(img, "DISPLAYNAME") or name
        description = _xml_text(img, "DESCRIPTION")
        flags = _xml_text(img, "FLAGS")
        total_bytes = _xml_int(img, "TOTALBYTES")
        hardlink_bytes = _xml_int(img, "HARDLINKBYTES")

        win = img.find("WINDOWS")
        arch_code = _xml_int(win, "ARCH", -1)
        arch = WIM_ARCH_MAP.get(arch_code, f"unknown-{arch_code}")
        edition_id = _xml_text(win, "EDITIONID")
        # Vista SP2 / Longhorn post-reset omit <EDITIONID> and use <FLAGS>.
        sku_id = re.sub(r"[\s_-]+", "", (edition_id or flags).strip().lower())
        installation_type = _xml_text(win, "INSTALLATIONTYPE")
        is_server = _detect_server_sku(installation_type, sku_id, name or display_name)

        ver = win.find("VERSION") if win is not None else None
        major = _xml_int(ver, "MAJOR")
        minor = _xml_int(ver, "MINOR")
        build = _xml_int(ver, "BUILD")
        sp_build = _xml_int(ver, "SPBUILD")
        sp_level = _xml_int(ver, "SPLEVEL")
        version = f"{major}.{minor}.{build}.{sp_build}" if major else ""
        cls = classify_windows_version(
            major, minor, build, sp_level=sp_level, sp_build=sp_build, arch=arch, is_server=is_server
        )

        langs: List[str] = []
        default_lang = ""
        langs_el = win.find("LANGUAGES") if win is not None else None
        if langs_el is not None:
            for l_el in langs_el.findall("LANGUAGE"):
                if l_el.text and l_el.text.strip():
                    langs.append(l_el.text.strip())
            default_lang = _xml_text(langs_el, "DEFAULT")
        if not default_lang and langs:
            default_lang = langs[0]
        if default_lang and default_lang not in langs:
            langs.insert(0, default_lang)

        images.append(
            WIMImageInfo(
                index=index,
                name=name,
                display_name=display_name,
                description=description,
                arch=arch,
                edition_id=edition_id,
                flags=flags,
                sku_id=sku_id,
                installation_type=installation_type,
                major=major,
                minor=minor,
                build=build,
                sp_build=sp_build,
                sp_level=sp_level,
                version=version,
                guest=cls.guest,
                release_label=cls.release_label,
                is_preview=cls.is_preview,
                is_server=cls.is_server,
                languages=langs,
                default_language=default_lang,
                total_bytes=total_bytes,
                hardlink_bytes=hardlink_bytes,
                source_image_path=source_image_path,
            )
        )
    return images


def parse_ei_cfg_text(text: str) -> EiCfgInfo:
    """Parse Microsoft sources/ei.cfg (section-value or key=value format)."""
    info = EiCfgInfo()
    section = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(";") or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        if "=" in line:
            key, val = (p.strip() for p in line.split("=", 1))
            key_l = key.lower()
            if key_l == "editionid":
                info.edition_id = val
            elif key_l == "channel":
                info.channel = val
            elif key_l == "vl":
                try:
                    info.vl = int(val)
                except ValueError:
                    pass
            continue
        if section == "editionid" and not info.edition_id:
            info.edition_id = line
        elif section == "channel" and not info.channel:
            info.channel = line
        elif section == "vl" and info.vl is None:
            try:
                info.vl = int(line)
            except ValueError:
                pass
    return info


def parse_lang_ini_text(text: str) -> List[str]:
    """Parse [Available UI Languages] from sources/lang.ini."""
    langs: List[str] = []
    in_section = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            in_section = line[1:-1].strip().lower() == "available ui languages"
            continue
        if in_section and "=" in line:
            lang = line.split("=", 1)[0].strip()
            if lang and lang not in langs:
                langs.append(lang)
    return langs


def choose_recommended_image(
    images: List[WIMImageInfo],
    ei_cfg: Optional[EiCfgInfo] = None,
    preferred_arch: Optional[str] = None,
) -> Optional[WIMImageInfo]:
    """Select the recommended edition index using preferred_arch, ei.cfg lock, and SKU priority."""
    if not images:
        return None
    pool = images
    if preferred_arch:
        filtered = [img for img in images if img.arch == preferred_arch]
        if filtered:
            pool = filtered
    else:
        # On dual-arch AIO ISOs containing both x64 and x86, default to x64.
        arches = {img.arch for img in images}
        if "x64" in arches and "x86" in arches:
            pool = [img for img in images if img.arch == "x64"]

    if ei_cfg and ei_cfg.edition_id:
        want = re.sub(r"[\s_-]+", "", ei_cfg.edition_id.strip().lower())
        for img in pool:
            if img.sku_id == want:
                return img
    for sku in SKU_PREFERENCE_ORDER:
        for img in pool:
            if img.sku_id == sku:
                return img
    for sku in SKU_PREFERENCE_ORDER:
        for img in pool:
            if img.sku_id.startswith(sku):
                return img
    return pool[0]


def _decode_ini_bytes(raw: bytes) -> str:
    if raw.startswith(b"\xff\xfe"):
        return raw.decode("utf-16-le", errors="replace").lstrip("\ufeff")
    if raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16-be", errors="replace").lstrip("\ufeff")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="replace")
    return raw.decode("latin-1")


def _strip_sif_comment(line: str) -> str:
    """Strip an inline semicolon comment without truncating semicolons inside quotes."""
    in_quotes = False
    for idx, ch in enumerate(line):
        if ch == '"':
            in_quotes = not in_quotes
        elif ch == ";" and not in_quotes:
            return line[:idx].strip()
    return line.strip()


def _parse_sif_sections(text: str, wanted_sections: Tuple[str, ...]) -> Dict[str, Dict[str, str]]:
    want = {s.lower() for s in wanted_sections}
    result: Dict[str, Dict[str, str]] = {s.lower(): {} for s in wanted_sections}
    current = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and "]" in line:
            sec = line[1 : line.index("]")].strip().lower()
            current = sec if sec in want else ""
            continue
        if not current or "=" not in line:
            continue
        clean = _strip_sif_comment(line)
        if "=" not in clean:
            continue
        k, v = clean.split("=", 1)
        result[current][k.strip().lower()] = v.strip().strip('"')
    return result


def parse_xp_metadata(
    txtsetup_bytes: bytes,
    setupp_bytes: Optional[bytes],
    prodspec_bytes: Optional[bytes],
    root_filenames: List[str],
    has_amd64: bool = False,
    layout_inf_bytes: Optional[bytes] = None,
    pe_version: Optional[PEVersionInfo] = None,
) -> XPMetadata:
    """Parse NT 5.x / Longhorn pre-reset TXTSETUP.SIF metadata (Win2k, Whistler, XP, 2003, Longhorn)."""
    meta = XPMetadata()
    txt = _decode_ini_bytes(txtsetup_bytes)
    sections = _parse_sif_sections(txt, ("setupdata", "nls"))

    setupdata = sections["setupdata"]
    if "majorversion" in setupdata:
        try:
            meta.major = int(setupdata["majorversion"])
        except ValueError:
            pass
    if "minorversion" in setupdata:
        try:
            meta.minor = int(setupdata["minorversion"])
        except ValueError:
            pass
    meta.architecture = setupdata.get("architecture", "amd64" if has_amd64 else "i386").lower()

    got_build = False
    if "build" in setupdata and setupdata["build"].isdigit():
        meta.build = int(setupdata["build"])
        got_build = True
    if "servicepack" in setupdata and setupdata["servicepack"].isdigit():
        meta.sp_level = max(meta.sp_level, int(setupdata["servicepack"]))

    # Extract [nls] LCID authoritatively
    nls = sections["nls"]
    meta.ansi_codepage = nls.get("ansicodepage", "")
    meta.oem_codepage = nls.get("oemcodepage", "")
    meta.unicode_casetable = nls.get("unicodecasetable", "")
    meta.default_layout = nls.get("defaultlayout", "")

    lcid = ""
    if meta.unicode_casetable:
        m = re.search(r",\s*([0-9a-fA-F]{4})\b", meta.unicode_casetable)
        if m:
            lcid = m.group(1).lower()
    if not lcid and meta.default_layout:
        m = re.search(r"([0-9a-fA-F]{4})$", meta.default_layout.strip())
        if m:
            lcid = m.group(1).lower()
    if not lcid and meta.ansi_codepage:
        m = re.search(r",\s*(\d+)\b", meta.ansi_codepage)
        if m:
            lcid = XP_CODEPAGE_FALLBACK_LCID.get(m.group(1), "")
    if not lcid:
        lcid = "0409"

    mapped = XP_LCID_MAP.get(lcid, XP_LCID_MAP["0409"])
    meta.lcid = lcid
    meta.language_group = mapped["language_group"]
    meta.locale_hex = mapped["locale_hex"]
    meta.input_locale = mapped["input_locale"]

    if setupp_bytes:
        setupp_sec = _parse_sif_sections(_decode_ini_bytes(setupp_bytes), ("pid",))["pid"]
        pid = setupp_sec.get("pid", "")
        meta.pid = pid
        tail = pid[-3:].upper() if len(pid) >= 3 else ""
        if tail == "270":
            meta.channel = "Volume"
        elif tail == "000":
            meta.channel = "Retail"
        elif tail == "OEM":
            meta.channel = "OEM"
        else:
            meta.channel = "Unknown"

    if prodspec_bytes:
        ps = _parse_sif_sections(_decode_ini_bytes(prodspec_bytes), ("product specification", "version"))
        spec = ps["product specification"]
        if spec.get("product"):
            meta.product_name = spec["product"]
        if spec.get("localization"):
            meta.localization = spec["localization"]
        drv_ver = ps["version"].get("driverver", "")
        m = re.search(r"(\d+)\.(\d+)\.(\d+)", drv_ver)
        if m:
            try:
                meta.major = int(m.group(1))
                meta.minor = int(m.group(2))
                meta.build = int(m.group(3))
                got_build = True
            except ValueError:
                pass

    if not got_build and layout_inf_bytes:
        ly = _parse_sif_sections(_decode_ini_bytes(layout_inf_bytes), ("version",))["version"]
        m = re.search(r"(\d+)\.(\d+)\.(\d+)", ly.get("driverver", ""))
        if m:
            try:
                meta.major = int(m.group(1))
                meta.minor = int(m.group(2))
                meta.build = int(m.group(3))
                got_build = True
            except ValueError:
                pass

    # PE version resource (e.g. WINNT32U.DLL / SETUP.EXE) refines exact build on Previews/Longhorn/Win2k
    # (Longhorn pre-reset ISOs often carry stale 5.2.3790 in PRODSPEC.INI while SETUP.EXE is 6.0.4074).
    if pe_version is not None and pe_version.major >= 5 and pe_version.build >= 1500:
        if not got_build or (pe_version.major, pe_version.minor, pe_version.build) > (
            meta.major,
            meta.minor,
            meta.build,
        ):
            meta.major = pe_version.major
            meta.minor = pe_version.minor
            meta.build = pe_version.build
            got_build = True

    # Only if none of TXTSETUP.SIF / PRODSPEC.INI / LAYOUT.INF / PE resource supplied a build,
    # fall back to the canonical RTM build for the observed (major, minor) — never fabricate 2600 for 5.0/5.2/6.0!
    if not got_build:
        fallback_builds = {
            (5, 0): (2195, "Windows 2000"),
            (5, 1): (2600, "Windows XP"),
            (5, 2): (3790, "Windows XP x64 / Server 2003"),
            (6, 0): (4074, "Windows Longhorn"),
        }
        fb_build, fb_name = fallback_builds.get((meta.major, meta.minor), (0, f"Windows NT {meta.major}.{meta.minor}"))
        meta.build = fb_build
        if meta.product_name == "Windows":
            meta.product_name = fb_name
    elif meta.product_name == "Windows":
        if (meta.major, meta.minor) == (5, 0):
            meta.product_name = "Windows 2000"
        elif (meta.major, meta.minor) == (5, 1):
            meta.product_name = "Windows XP"
        elif (meta.major, meta.minor) == (5, 2):
            meta.product_name = "Windows XP Professional x64" if not meta.is_server else "Windows Server 2003"
        elif (meta.major, meta.minor) == (6, 0):
            meta.product_name = "Windows Longhorn"

    upper_files = sorted({name.upper() for name in root_filenames})
    tags = [
        name
        for name in upper_files
        if name.startswith("WIN51") or name.startswith("WIN5") or name.startswith("CDROM")
    ]
    meta.win51_tags = tags

    # Determine SKU & Server vs Workstation
    prod_type = setupdata.get("producttype", "").strip()
    if prod_type in ("1", "2", "3"):
        meta.is_server = True
    if any(t.startswith(("WIN51IA", "WIN51IS", "WIN51IB", "WIN52", "CDROM_IA", "CDROM_IS")) for t in tags):
        meta.is_server = True
        meta.sku_id = "server"
    elif "server" in meta.product_name.lower():
        meta.is_server = True
        meta.sku_id = "server"
    elif any(t.startswith(("WIN51AP", "WIN51IP", "CDROM_IP")) for t in tags):
        meta.sku_id = "professional"
    elif any(t.startswith("WIN51IC") for t in tags):
        meta.sku_id = "home"
    elif "home" in meta.product_name.lower():
        meta.sku_id = "home"
    else:
        meta.sku_id = "professional"

    # Extract service pack level (0 = RTM when no .SP* / CDROMSP* / spN.cab / ServicePack exists!)
    sp = meta.sp_level
    for t in tags:
        m = re.search(r"\.SP(\d+)$", t)
        if m:
            sp = max(sp, int(m.group(1)))
        m2 = re.search(r"CDROMSP(\d+)", t)
        if m2:
            sp = max(sp, int(m2.group(1)))
    if sp == 0:
        cab = setupdata.get("drivercabname", "").lower()
        for candidate in (4, 3, 2, 1):
            if f"sp{candidate}.cab" in cab:
                sp = candidate
                break
    meta.sp_level = sp

    return meta


def _arch_support_check(arch: str, display_name: str, build: int) -> Tuple[bool, str, str]:
    """Only reject CPU architectures incompatible with the x86/x64 emulator."""
    if arch in ("x86", "x64"):
        return True, "", ""
    if arch == "arm64":
        return (
            False,
            "ARM64_NOT_SUPPORTED_ON_X86_EMULATOR",
            (
                f"Detected ARM64 image ({display_name}, build {build}). "
                "Virtual Aero Glass emulates x86/x64 Windows only; use Apple Virtualization.framework or UTM for ARM64 Windows."
            ),
        )
    return (
        False,
        f"UNSUPPORTED_ARCH_{arch.upper()}",
        f"Unsupported Windows CPU architecture: {arch} (emulator targets x86/x64 only).",
    )


def _discover_wim_candidates(mount_root: Path) -> List[Tuple[Path, str, Path]]:
    """Return list of (install_img_path, fmt, sources_dir) covering standard, dual-arch AIO, and Longhorn."""
    found: List[Tuple[Path, str, Path]] = []
    search_roots = [
        ("sources",),
        ("x64", "sources"),
        ("x86", "sources"),
    ]
    for dir_parts in search_roots:
        sdir = find_ci(mount_root, *dir_parts)
        if not sdir or not sdir.is_dir():
            continue
        for fname, fmt in (("install.wim", "wim"), ("install.esd", "esd"), ("install.swm", "swm")):
            cand = find_ci(sdir, fname)
            if cand and cand.is_file():
                found.append((cand, fmt, sdir))
                break
    if not found:
        # Early Longhorn (e.g. 4008..4093) occasionally places INSTALL.WIM at root or I386/
        for parts in (("INSTALL.WIM",), ("I386", "INSTALL.WIM")):
            cand = find_ci(mount_root, *parts)
            if cand and cand.is_file():
                found.append((cand, "wim", cand.parent))
                break
    return found


def _inspect_wim_candidates(
    iso_path: Path,
    iso_size: int,
    mounted: MountedISO,
    candidates: List[Tuple[Path, str, Path]],
    preferred_arch: Optional[str],
    warnings: List[str],
) -> Optional[ISOInspectionResult]:
    all_images: List[WIMImageInfo] = []
    meta_by_img_path: Dict[str, Tuple[str, int, Path]] = {}

    for install_img, img_fmt, sources_dir in candidates:
        rel_path = str(install_img.relative_to(mounted.mount_point))
        try:
            wim_ver, install_xml = read_wim_xml_bytes(install_img)
            imgs = parse_wim_xml_bytes(install_xml, source_image_path=rel_path)
            if not imgs:
                warnings.append(f"No <IMAGE> entries in {rel_path}")
                continue
            all_images.extend(imgs)
            meta_by_img_path[rel_path] = (img_fmt, wim_ver, sources_dir)
        except (ISOInspectError, ET.ParseError, UnicodeDecodeError) as exc:
            # Legacy Longhorn pre-1.0 WIM headers fall through gracefully to TXTSETUP/PE fallback.
            warnings.append(f"Could not parse WIM XML in {rel_path}: {exc}")

    if not all_images:
        return None

    # Deduplicate available architectures preserving deterministic order
    avail_arches = sorted({img.arch for img in all_images}, key=lambda a: (0 if a == "x64" else (1 if a == "x86" else 2), a))

    # Pick primary sources directory (first candidate or matching recommended image)
    first_sources = candidates[0][2]
    ei_cfg: Optional[EiCfgInfo] = None
    ei_path = find_ci(first_sources, "ei.cfg")
    if ei_path and ei_path.is_file():
        ei_cfg = parse_ei_cfg_text(_decode_ini_bytes(ei_path.read_bytes()))

    rec = choose_recommended_image(all_images, ei_cfg, preferred_arch=preferred_arch)
    assert rec is not None

    rec_rel = rec.source_image_path or str(candidates[0][0].relative_to(mounted.mount_point))
    img_fmt, wim_version, active_sources = meta_by_img_path.get(
        rec_rel, (candidates[0][1], 0, first_sources)
    )

    # Re-read ei.cfg from active_sources if different (dual-arch AIO ISO)
    if active_sources != first_sources:
        ei_path2 = find_ci(active_sources, "ei.cfg")
        if ei_path2 and ei_path2.is_file():
            ei_cfg = parse_ei_cfg_text(_decode_ini_bytes(ei_path2.read_bytes()))

    lang_ini_langs: List[str] = []
    lang_ini_path = find_ci(active_sources, "lang.ini")
    if lang_ini_path and lang_ini_path.is_file():
        lang_ini_langs = parse_lang_ini_text(_decode_ini_bytes(lang_ini_path.read_bytes()))

    winpe_langs: List[str] = []
    winpe_default = ""
    boot_wim = find_ci(active_sources, "boot.wim")
    if boot_wim and boot_wim.is_file():
        try:
            _, boot_xml = read_wim_xml_bytes(boot_wim)
            boot_images = parse_wim_xml_bytes(boot_xml)
            setup_img = next((i for i in boot_images if i.index == 2), boot_images[-1] if boot_images else None)
            if setup_img is not None:
                winpe_langs = list(setup_img.languages)
                winpe_default = setup_img.default_language
        except (ISOInspectError, ET.ParseError, UnicodeDecodeError) as exc:
            warnings.append(f"boot.wim XML fallback ({boot_wim.name}): {exc}")

    if not winpe_default:
        winpe_default = lang_ini_langs[0] if lang_ini_langs else (rec.default_language or "en-US")
    if not winpe_langs and winpe_default:
        winpe_langs = [winpe_default]

    has_efi_x64 = (
        find_ci(mounted.mount_point, "efi", "boot", "bootx64.efi") is not None
        or find_ci(mounted.mount_point, "x64", "efi", "boot", "bootx64.efi") is not None
    )
    has_efi_ia32 = (
        find_ci(mounted.mount_point, "efi", "boot", "bootia32.efi") is not None
        or find_ci(mounted.mount_point, "x86", "efi", "boot", "bootia32.efi") is not None
    )

    cls = classify_windows_version(
        rec.major,
        rec.minor,
        rec.build,
        sp_level=rec.sp_level,
        sp_build=rec.sp_build,
        arch=rec.arch,
        is_server=rec.is_server,
    )
    supported, unsup_reason, unsup_msg = _arch_support_check(rec.arch, rec.display_name, rec.build)
    tier = cls.support_tier if supported else "unsupported"

    return ISOInspectionResult(
        iso_path=str(iso_path),
        iso_size_bytes=iso_size,
        volume_name=mounted.volume_name,
        filesystem_type=mounted.filesystem_type,
        installer_kind="wim",
        guest=cls.guest,
        arch=rec.arch,
        build=str(rec.build),
        version=rec.version,
        nt_major=rec.major,
        nt_minor=rec.minor,
        release_label=cls.release_label,
        default_language=rec.default_language or (lang_ini_langs[0] if lang_ini_langs else "en-US"),
        languages=list(rec.languages) if rec.languages else list(lang_ini_langs),
        winpe_default_language=winpe_default,
        winpe_languages=winpe_langs,
        recommended_index=rec.index,
        recommended_sku=rec.sku_id,
        recommended_display_name=rec.display_name,
        supported=supported,
        support_tier=tier,
        is_preview=cls.is_preview,
        is_server=cls.is_server,
        available_arches=avail_arches,
        unsupported_reason=unsup_reason,
        unsupported_message=unsup_msg,
        requires_ovmf_tpm=cls.requires_ovmf_tpm,
        advisories=list(cls.advisories),
        warnings=list(warnings),
        install_image_path=rec_rel,
        install_image_format=img_fmt,
        wim_version=wim_version,
        has_efi_boot_x64=has_efi_x64,
        has_efi_boot_ia32=has_efi_ia32,
        ei_cfg=ei_cfg,
        lang_ini_languages=lang_ini_langs,
        images=all_images,
        xp=None,
    )


def _find_fallback_pe_version(mount_root: Path, prefer_dir: Optional[Path] = None) -> Optional[PEVersionInfo]:
    """Probe standard Windows setup PE binaries for VS_FIXEDFILEINFO version metadata."""
    candidates: List[Path] = []
    if prefer_dir is not None:
        for name in ("WINNT32U.DLL", "WINNT32.EXE", "SETUP.EXE"):
            p = find_ci(prefer_dir, name)
            if p and p.is_file():
                candidates.append(p)
    for parts in (
        ("sources", "setup.exe"),
        ("setup.exe",),
        ("I386", "SETUP.EXE"),
        ("I386", "WINNT32U.DLL"),
        ("I386", "WINNT32.EXE"),
        ("AMD64", "SETUP.EXE"),
        ("AMD64", "WINNT32U.DLL"),
        ("AMD64", "WINNT32.EXE"),
    ):
        p = find_ci(mount_root, *parts)
        if p and p.is_file() and p not in candidates:
            candidates.append(p)
    for cand in candidates:
        ver = read_pe_version_info(cand)
        if ver is not None:
            return ver
    return None


def _inspect_xp_tree(
    iso_path: Path,
    iso_size: int,
    mounted: MountedISO,
    txtsetup_path: Path,
    has_amd64: bool,
    warnings: List[str],
) -> ISOInspectionResult:
    arch_dir = txtsetup_path.parent
    i386_fallback = find_ci(mounted.mount_point, "I386") if has_amd64 else None

    def _find_meta_file(filename: str) -> Optional[Path]:
        p = find_ci(arch_dir, filename)
        if p and p.is_file():
            return p
        if i386_fallback and i386_fallback.is_dir():
            p2 = find_ci(i386_fallback, filename)
            if p2 and p2.is_file():
                return p2
        return None

    setupp_path = _find_meta_file("SETUPP.INI")
    prodspec_path = _find_meta_file("PRODSPEC.INI")
    layout_path = _find_meta_file("LAYOUT.INF")
    root_names = [p.name for p in mounted.mount_point.iterdir()]
    pe_ver = _find_fallback_pe_version(mounted.mount_point, prefer_dir=arch_dir)

    xp = parse_xp_metadata(
        txtsetup_bytes=txtsetup_path.read_bytes(),
        setupp_bytes=setupp_path.read_bytes() if setupp_path and setupp_path.is_file() else None,
        prodspec_bytes=prodspec_path.read_bytes() if prodspec_path and prodspec_path.is_file() else None,
        root_filenames=root_names,
        has_amd64=has_amd64,
        layout_inf_bytes=layout_path.read_bytes() if layout_path and layout_path.is_file() else None,
        pe_version=pe_ver,
    )
    arch = "x64" if has_amd64 or xp.architecture == "amd64" else "x86"
    cls = classify_windows_version(
        xp.major, xp.minor, xp.build, sp_level=xp.sp_level, arch=arch, is_server=xp.is_server
    )
    bcp47 = XP_LCID_MAP.get(xp.lcid, XP_LCID_MAP["0409"])["bcp47"]
    version = f"{xp.major}.{xp.minor}.{xp.build}.0"
    display_name = f"{xp.product_name} {cls.release_label}".strip()

    supported, unsup_reason, unsup_msg = _arch_support_check(arch, display_name, xp.build)
    tier = cls.support_tier if supported else "unsupported"

    return ISOInspectionResult(
        iso_path=str(iso_path),
        iso_size_bytes=iso_size,
        volume_name=mounted.volume_name,
        filesystem_type=mounted.filesystem_type,
        installer_kind="xp",
        guest=cls.guest,
        arch=arch,
        build=str(xp.build),
        version=version,
        nt_major=xp.major,
        nt_minor=xp.minor,
        release_label=cls.release_label,
        default_language=bcp47,
        languages=[bcp47],
        winpe_default_language=bcp47,
        winpe_languages=[bcp47],
        recommended_index=None,
        recommended_sku=xp.sku_id,
        recommended_display_name=display_name,
        supported=supported,
        support_tier=tier,
        is_preview=cls.is_preview,
        is_server=cls.is_server,
        available_arches=[arch],
        unsupported_reason=unsup_reason,
        unsupported_message=unsup_msg,
        requires_ovmf_tpm=cls.requires_ovmf_tpm,
        advisories=list(cls.advisories),
        warnings=list(warnings),
        install_image_path=str(txtsetup_path.relative_to(mounted.mount_point)),
        install_image_format="i386",
        xp=xp,
    )


def _inspect_pe_fallback(
    iso_path: Path,
    iso_size: int,
    mounted: MountedISO,
    warnings: List[str],
) -> Optional[ISOInspectionResult]:
    """Fallback for exotic early Longhorn ISOs whose install WIM lacks standard XML and have no TXTSETUP.SIF."""
    # First check if sources/boot.wim carries readable WIM XML (common on transitional Longhorn ISOs)
    boot_wim = find_ci(mounted.mount_point, "sources", "boot.wim")
    if boot_wim and boot_wim.is_file():
        try:
            boot_ver, boot_xml = read_wim_xml_bytes(boot_wim)
            boot_imgs = parse_wim_xml_bytes(boot_xml, source_image_path=str(boot_wim.relative_to(mounted.mount_point)))
            bimg = next((i for i in boot_imgs if i.index == 2), boot_imgs[-1] if boot_imgs else None)
            if bimg is not None and bimg.major >= 5 and bimg.build >= 1500:
                cls = classify_windows_version(bimg.major, bimg.minor, bimg.build, arch=bimg.arch)
                supported, unsup_reason, unsup_msg = _arch_support_check(bimg.arch, bimg.display_name, bimg.build)
                tier = cls.support_tier if supported else "unsupported"
                advisories = list(cls.advisories)
                advisories.append("Fingerprinted via sources/boot.wim fallback (install.wim uses legacy/non-standard header).")
                return ISOInspectionResult(
                    iso_path=str(iso_path),
                    iso_size_bytes=iso_size,
                    volume_name=mounted.volume_name,
                    filesystem_type=mounted.filesystem_type,
                    installer_kind="pe-fallback",
                    guest=cls.guest,
                    arch=bimg.arch,
                    build=str(bimg.build),
                    version=bimg.version,
                    nt_major=bimg.major,
                    nt_minor=bimg.minor,
                    release_label=cls.release_label,
                    default_language=bimg.default_language or "en-US",
                    languages=list(bimg.languages) or ["en-US"],
                    winpe_default_language=bimg.default_language or "en-US",
                    winpe_languages=list(bimg.languages) or ["en-US"],
                    recommended_index=1,
                    recommended_sku="unknown",
                    recommended_display_name=bimg.display_name or f"Windows {cls.guest} {cls.release_label}",
                    supported=supported,
                    support_tier=tier,
                    is_preview=cls.is_preview,
                    is_server=cls.is_server,
                    available_arches=[bimg.arch],
                    unsupported_reason=unsup_reason,
                    unsupported_message=unsup_msg,
                    requires_ovmf_tpm=cls.requires_ovmf_tpm,
                    advisories=advisories,
                    warnings=list(warnings),
                    install_image_path=str(boot_wim.relative_to(mounted.mount_point)),
                    install_image_format="wim",
                    wim_version=boot_ver,
                    has_efi_boot_x64=find_ci(mounted.mount_point, "efi", "boot", "bootx64.efi") is not None,
                    has_efi_boot_ia32=find_ci(mounted.mount_point, "efi", "boot", "bootia32.efi") is not None,
                )
        except (ISOInspectError, ET.ParseError, UnicodeDecodeError) as exc:
            warnings.append(f"boot.wim fallback unreadable: {exc}")

    pe_ver = _find_fallback_pe_version(mounted.mount_point)
    if pe_ver is None:
        return None
    cls = classify_windows_version(pe_ver.major, pe_ver.minor, pe_ver.build, arch=pe_ver.arch)
    display_name = f"Windows {cls.guest} {cls.release_label}".strip()
    supported, unsup_reason, unsup_msg = _arch_support_check(pe_ver.arch, display_name, pe_ver.build)
    tier = cls.support_tier if supported else "unsupported"
    lang_ini = find_ci(mounted.mount_point, "sources", "lang.ini")
    langs = parse_lang_ini_text(_decode_ini_bytes(lang_ini.read_bytes())) if lang_ini and lang_ini.is_file() else ["en-US"]
    default_lang = langs[0] if langs else "en-US"
    advisories = list(cls.advisories)
    advisories.append("Fingerprinted via setup PE version resource fallback (legacy/non-standard WIM header).")

    return ISOInspectionResult(
        iso_path=str(iso_path),
        iso_size_bytes=iso_size,
        volume_name=mounted.volume_name,
        filesystem_type=mounted.filesystem_type,
        installer_kind="pe-fallback",
        guest=cls.guest,
        arch=pe_ver.arch,
        build=str(pe_ver.build),
        version=f"{pe_ver.major}.{pe_ver.minor}.{pe_ver.build}.{pe_ver.revision}",
        nt_major=pe_ver.major,
        nt_minor=pe_ver.minor,
        release_label=cls.release_label,
        default_language=default_lang,
        languages=langs,
        winpe_default_language=default_lang,
        winpe_languages=langs,
        recommended_index=1,
        recommended_sku="unknown",
        recommended_display_name=display_name,
        supported=supported,
        support_tier=tier,
        is_preview=cls.is_preview,
        is_server=cls.is_server,
        available_arches=[pe_ver.arch],
        unsupported_reason=unsup_reason,
        unsupported_message=unsup_msg,
        requires_ovmf_tpm=cls.requires_ovmf_tpm,
        advisories=advisories,
        warnings=list(warnings),
        install_image_path="sources/setup.exe",
        install_image_format="pe",
        has_efi_boot_x64=find_ci(mounted.mount_point, "efi", "boot", "bootx64.efi") is not None,
        has_efi_boot_ia32=find_ci(mounted.mount_point, "efi", "boot", "bootia32.efi") is not None,
    )


def inspect_iso(iso_path: Path, preferred_arch: Optional[str] = None) -> ISOInspectionResult:
    """Inspect any Windows ISO image read-only and return structured fingerprint metadata."""
    resolved = iso_path.expanduser().resolve()
    if not resolved.is_file():
        raise ISOInspectError(f"ISO file not found: {resolved}")
    iso_size = resolved.stat().st_size
    warnings: List[str] = []

    with mount_iso_readonly(resolved) as mounted:
        # Branch 1: WIM/ESD/SWM (standard, dual-arch AIO, post-reset Longhorn .. Win11+)
        wim_candidates = _discover_wim_candidates(mounted.mount_point)
        if wim_candidates:
            res = _inspect_wim_candidates(resolved, iso_size, mounted, wim_candidates, preferred_arch, warnings)
            if res is not None:
                return res

        # Branch 2: NT 5.x / Longhorn pre-reset (`AMD64/TXTSETUP.SIF` or `I386/TXTSETUP.SIF`)
        amd64_txt = find_ci(mounted.mount_point, "AMD64", "TXTSETUP.SIF")
        i386_txt = find_ci(mounted.mount_point, "I386", "TXTSETUP.SIF")
        if amd64_txt and amd64_txt.is_file() and (preferred_arch != "x86" or not i386_txt):
            return _inspect_xp_tree(resolved, iso_size, mounted, amd64_txt, has_amd64=True, warnings=warnings)
        if i386_txt and i386_txt.is_file():
            return _inspect_xp_tree(resolved, iso_size, mounted, i386_txt, has_amd64=False, warnings=warnings)

        # Branch 3: Exotic legacy Longhorn PE version resource fallback
        pe_res = _inspect_pe_fallback(resolved, iso_size, mounted, warnings)
        if pe_res is not None:
            return pe_res

        raise ISOInspectError(
            f"Unrecognized ISO layout in {resolved} (volume={mounted.volume_name!r}): "
            "neither WIM/ESD/SWM, TXTSETUP.SIF, nor setup PE version metadata found."
        )


def format_inspection_summary(res: ISOInspectionResult) -> str:
    status = f"SUPPORTED (tier={res.support_tier})" if res.supported else f"BLOCKED ({res.unsupported_reason})"
    flags = []
    if res.is_preview:
        flags.append("preview")
    if res.is_server:
        flags.append("server")
    if len(res.available_arches) > 1:
        flags.append(f"multi-arch={','.join(res.available_arches)}")
    flag_str = f" ({', '.join(flags)})" if flags else ""
    lines = [
        f"ISO:        {res.iso_path} ({res.iso_size_bytes / (1024 ** 3):.2f} GiB)",
        f"Volume:     {res.volume_name} ({res.filesystem_type})",
        f"Status:     {status}{flag_str}",
        f"OS:         {res.guest} {res.release_label} ({res.version}, build {res.build}) [{res.arch}]",
        f"Edition:    {res.recommended_display_name} (sku={res.recommended_sku}, index={res.recommended_index})",
        f"Language:   install={res.default_language} | winpe={res.winpe_default_language}",
    ]
    if res.unsupported_message:
        lines.append(f"Reason:     {res.unsupported_message}")
    for adv in res.advisories:
        lines.append(f"Advisory:   {adv}")
    for warn in res.warnings:
        lines.append(f"Warning:    {warn}")
    if res.ei_cfg:
        lines.append(
            f"ei.cfg:     edition={res.ei_cfg.edition_id or '-'} channel={res.ei_cfg.channel or '-'} vl={res.ei_cfg.vl}"
        )
    if res.xp:
        lines.append(
            f"NT5 Meta:   channel={res.xp.channel} pid={res.xp.pid or '-'} "
            f"lcid={res.xp.lcid} lang_group={res.xp.language_group} tags={','.join(res.xp.win51_tags)}"
        )
    if res.images:
        lines.append(f"WIM Images: {len(res.images)} ({res.install_image_path}, format={res.install_image_format})")
        for img in res.images:
            mark = "*" if (img.index == res.recommended_index and img.source_image_path == res.install_image_path) else " "
            lines.append(
                f"  {mark} [{img.index}] {img.display_name} "
                f"(sku={img.sku_id}, arch={img.arch}, ver={img.version}, lang={img.default_language}, "
                f"net={img.net_bytes / (1024 ** 3):.2f} GiB)"
            )
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Zero-dependency universal Windows ISO fingerprint inspector")
    parser.add_argument("iso", type=Path, help="Path to a Windows .iso image")
    parser.add_argument("--arch", choices=("x86", "x64"), default=None, help="Preferred arch for dual-arch AIO ISOs")
    parser.add_argument("--json", action="store_true", help="Output structured JSON")
    args = parser.parse_args(argv)
    try:
        result = inspect_iso(args.iso, preferred_arch=args.arch)
    except ISOInspectError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(format_inspection_summary(result))
    return 0 if result.supported else 1


if __name__ == "__main__":
    sys.exit(main())
