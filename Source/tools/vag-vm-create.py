#!/usr/bin/env python3
"""ChimeraVM universal Windows VM creator & Golden Base lifecycle CLI.

Uses a continuous NT (major, minor, build) + architecture capability model
isomorphic to Source/VirtualIntelMac/VIMWindowsProfiles.h — supporting
Windows 2000, Whistler/XP (RTM..SP3, x86 & x64), Server 2003, Longhorn
(pre-reset & post-reset), Vista, Win7, Win8 (DP/CP/RP/RTM), Win8.1, 2014
Technical Preview (6.4), Win10 (TP/1507..22H2), Windows Server, Windows 11
(21996..28000+), and future x86/x64 NT builds.

Subcommands:
  - inspect        Read-only zero-dependency universal ISO fingerprinting
  - create         Create a .vintelmac VM + optional zero-ISO-modification Express media
  - batch          Discover and inspect/create VMs from a directory of Windows ISOs
  - clone          Instant thin overlay VM from a Golden Base (.base.qcow2 or .vintelmac)
  - reset-overlay  Reset an overlay VM back to its backing base in ~10 ms
  - seal-base      Compact and write-protect (chmod 444, zlib) a VM disk into Bases/
"""

from __future__ import annotations

import argparse
import base64
import ctypes
from dataclasses import dataclass
import datetime
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
import xml.sax.saxutils as xml_escape
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import vag_iso_inspect as iso_inspect  # noqa: E402
from vag_iso_inspect import (  # noqa: E402
    ISOInspectError,
    ISOInspectionResult,
    NTVersion,
    WIMImageInfo,
    classify_windows_version,
    parse_nt_version,
)


# Match VIMLibraryLocation.defaultURL, shared with Virtual Intel Mac.
DEFAULT_LIBRARY = Path.home() / "Library" / "Application Support" / "Virtual Intel Mac"
# VIMWindowsUpdateCatalog keeps the update cache separate from the VM library.
DEFAULT_UPDATES_CACHE = Path.home() / "Library/Application Support/ChimeraVM/UpdatesCache"
DEFAULT_UPDATES_CATALOG = SCRIPT_DIR.parent / "VirtualIntelMac/Support/windows-updates-catalog.json"
if not DEFAULT_UPDATES_CATALOG.is_file():
    DEFAULT_UPDATES_CATALOG = SCRIPT_DIR.parent / "support/windows-updates-catalog.json"
EXPRESS_TEMPLATES_DIR = SCRIPT_DIR / "ExpressInstall"
ALLOWED_UPDATE_HOSTS = ("download.windowsupdate.com", "update.microsoft.com")
CATALOG_DOWNLOAD_DIALOG_URL = "https://www.catalog.update.microsoft.com/DownloadDialog.aspx"

# Shared contract constants (aligned with Source/VirtualIntelMac/VIMWindowsProfiles.h)
VALID_GUESTS = (
    "win2k",
    "winxp",
    "longhorn",
    "vista",
    "win7",
    "win8",
    "win81",
    "win10",
    "win11",
    "windows",
)
VALID_ARCHES = ("x86", "x64")
VALID_CHIPSETS = ("pc", "q35")
VALID_STORAGE_BUSES = ("ide", "ahci", "nvme", "virtio-scsi")
VALID_NETWORK_ADAPTERS = ("rtl8139", "e1000", "e1000e", "e1000-82545em", "virtio-net-pci")
VALID_AUDIO_DEVICES = ("ac97", "es1370", "usb-audio", "intel-hda", "ich9-intel-hda")
VALID_WINDOWS_GPUS = ("neptune", "virtio-vga-gl", "virtio-gpu", "vga", "vmware-svga")
VALID_FIRMWARE_SOURCES = ("seabios", "ovmf-x64")
VALID_SHARED_FOLDER_BACKENDS = ("auto", "virtiofs", "webdav")
VALID_VRAM_MIBS = (2048, 4096, 8192)
VALID_WINDOWS_UPDATES_MODES = ("auto", "require", "offline", "skip")

X86_MAX_MEMORY_MIB_EXCLUSIVE = 3584
MIN_MEMORY_MIB = 1024
MAX_X64_MEMORY_MIB = 1048576

# Continuous NT kernel / in-box driver capability milestones (isomorphic to VIMWindowsProfiles.h)
BUILD_INBOX_AHCI = 5219       # Longhorn post-reset / Vista+ (msahci.sys)
BUILD_INBOX_E1000 = 5219      # Longhorn post-reset / Vista+ (e1g60 / e1000)
BUILD_WDDM = 6000             # Vista RTM+ (WDDM 1.0/1.1/1.2/1.3/2.x/3.x)
BUILD_INBOX_HDA = 6500        # Win7 pre-beta+ clean HDA audio
BUILD_OOBE_WIRELESS = 7600    # Win7 RTM+ <OOBE><HideWirelessSetupInOOBE>
BUILD_VIRTIOFS = 7601         # Win7 SP1+ (6.1.7601; Win7 RTM 7600 cannot install KB4474419)
BUILD_INBOX_E1000E = 8102     # Win8 Developer Preview+ (e1i63x64 / e1000e)
BUILD_INBOX_XHCI = 8102       # Win8 Developer Preview+ (usbxhci.sys)
BUILD_SUPPORTS_Q35 = 8102     # Win8 Developer Preview+ x64
BUILD_SUPPORTS_OVMF64 = 8102  # Win8 Developer Preview+ x64
BUILD_INBOX_NVME = 9431       # Win8.1 Preview+ (stornvme.sys)
BUILD_WIN81_HIDPI = 9600      # Win8.1 RTM+ native 200% (192 DPI) HiDPI & Retina default ON
BUILD_OOBE_ONLINE_HIDE = 8102 # Win8+ <OOBE><HideOnlineAccountScreens>
BUILD_WIN10_RTM = 10240       # Win10 1507+ (Q35 x64 NVMe default, modern Intel ISA baseline)
BUILD_OOBE_NO_NETLOC = 10240  # Win10 1507+ deprecated <NetworkLocation>
BUILD_MODERN_HEAVY = 17763    # Win10 1809+ / Win11 higher RAM/disk defaults
BUILD_WIN11_MIN = 21996       # Windows 11 (21996 leaked preview .. 28000+ & future)

# Microsoft public Generic Install Keys & KMS Client Setup Keys (GVLK).
# Used ONLY to select the edition and bypass the WinPE key prompt during
# unattended deployment — never performs activation.
GENERIC_INSTALL_KEYS: Dict[str, Dict[str, Dict[str, str]]] = {
    # Windows Vista WinPE strictly pauses on an empty <ProductKey> (unlike Win7 SP1).
    # Non-activatable Microsoft WAIK/OPK default setup keys (retail) and official KMS GVLKs (volume).
    "vista": {
        "retail": {
            "ultimate": "VMCB9-FDRV6-6CDQM-RV23K-RP8F7",
            "business": "4D2XH-PRBMM-8Q22B-K8BM3-MRW4W",
            "homepremium": "X9HTF-MKJQQ-XK376-TJ7T4-76PKF",
            "homebasic": "RCG7P-TX42D-HM8FM-TCFCW-3V4VD",
            "starter": "X9PYV-YBQRV-9BXWV-TQDMK-QDWK4",
        },
        "volume": {
            "business": "YFKBB-PQJJV-G996G-VWGXY-2V3X8",
            "enterprise": "VKK3X-68KWM-X2YGT-QR4M6-4BWMV",
        },
    },
    "win8": {
        "retail": {
            "professional": "XKY4K-2NRWR-8F6P2-448RF-CRYQH",
            "core": "FB4WR-32NVD-4RW79-XQFWH-CYQG3",
            "professionalwmc": "RR3BN-3YY9P-9D7FC-7J4YF-QGJXW",
        },
        "volume": {
            "professional": "NG4HW-VH26C-733KW-K6F98-J8CK4",
            "enterprise": "32JNW-9KQ84-P47T8-D8GGY-CWCK7",
            "core": "BN3D2-R7TKB-3YPBD-8DRP2-27GG4",
        },
    },
    "win81": {
        "retail": {
            "professional": "XHQ8N-C3MCJ-RQXB6-WCHYG-C9WKB",
            "core": "334NH-RXG76-64THK-C7CKG-D3VPT",
            "professionalwmc": "GBFNG-2X3TC-8R27F-RMKYB-JK7QT",
        },
        "volume": {
            "professional": "GCRJD-8NW9H-F2CDX-CCM8D-9D6T9",
            "enterprise": "MHF9N-XY6XB-WVXMC-BTDCT-MKKG7",
            "core": "M9Q9P-WNJJT-6PXPY-DWX8H-6XWKK",
        },
    },
    "win10": {
        "retail": {
            "professional": "VK7JG-NPHTM-C97JM-9MPGT-3V66T",
            "core": "YTMG3-N6DKC-DKB77-7M9GH-8HVX7",
            "corecountryspecific": "N2434-X9D7W-8PF6X-8DV9T-8TYMD",
            "coresinglelanguage": "BT79Q-G7N6G-PGBYW-4YWX6-6F4BT",
            "education": "YNMGQ-8RYV3-4PGQ3-C8XTP-7CFBY",
            "professionaleducation": "8PTT6-RNW4C-6V7J2-C2D3X-MHBPB",
            "professionalworkstation": "DXG7C-N36C4-C4HTG-X4T3X-2YV77",
            "enterprise": "XGVPP-NMH47-7TTHJ-W3FW7-8HV2C",
        },
        "volume": {
            "professional": "W269N-WFGWX-YVC9B-4J6C9-T83GX",
            "enterprise": "NPPR9-FWDCX-D2C8J-H872K-2YT43",
            "education": "NW6C2-QMPVW-D7KKK-3GKT6-VCFB2",
            "professionaleducation": "6TP4R-GNPTD-KYYHQ-7B7DP-J447Y",
            "professionalworkstation": "NRG8B-VKK3Q-CXVCJ-9G2XF-6Q84J",
            "core": "TX9XD-98N7V-6WMQ6-BX7FG-H8Q99",
        },
    },
    # Windows 11 shares Microsoft's public Generic Install Keys & GVLKs with Win10
    "win11": {
        "retail": {
            "professional": "VK7JG-NPHTM-C97JM-9MPGT-3V66T",
            "core": "YTMG3-N6DKC-DKB77-7M9GH-8HVX7",
            "corecountryspecific": "N2434-X9D7W-8PF6X-8DV9T-8TYMD",
            "coresinglelanguage": "BT79Q-G7N6G-PGBYW-4YWX6-6F4BT",
            "education": "YNMGQ-8RYV3-4PGQ3-C8XTP-7CFBY",
            "professionaleducation": "8PTT6-RNW4C-6V7J2-C2D3X-MHBPB",
            "professionalworkstation": "DXG7C-N36C4-C4HTG-X4T3X-2YV77",
            "enterprise": "XGVPP-NMH47-7TTHJ-W3FW7-8HV2C",
        },
        "volume": {
            "professional": "W269N-WFGWX-YVC9B-4J6C9-T83GX",
            "enterprise": "NPPR9-FWDCX-D2C8J-H872K-2YT43",
            "education": "NW6C2-QMPVW-D7KKK-3GKT6-VCFB2",
            "professionaleducation": "6TP4R-GNPTD-KYYHQ-7B7DP-J447Y",
            "professionalworkstation": "NRG8B-VKK3Q-CXVCJ-9G2XF-6Q84J",
            "core": "TX9XD-98N7V-6WMQ6-BX7FG-H8Q99",
        },
    },
}

# BCP-47 -> default Windows InputLocale (LCID:KLID)
BCP47_INPUT_LOCALE: Dict[str, str] = {
    "en-us": "0409:00000409",
    "en-gb": "0809:00000809",
    "zh-cn": "0804:00000804",
    "zh-tw": "0404:00000404",
    "zh-hk": "0c04:00000409",
    "ja-jp": "0411:00000411",
    "de-de": "0407:00000407",
    "fr-fr": "040c:0000040c",
    "ko-kr": "0412:00000412",
    "es-es": "0c0a:0000040a",
    "it-it": "0410:00000410",
    "ru-ru": "0419:00000419",
    "pt-br": "0416:00000416",
}

# CLDR IANA timezone -> (Windows Registry English TimeZone ID, NT5 TimeZone numeric index)
IANA_TO_WINDOWS_TZ: Dict[str, Tuple[str, str]] = {
    "UTC": ("UTC", "085"),
    "Etc/UTC": ("UTC", "085"),
    "Etc/GMT": ("GMT Standard Time", "085"),
    "Asia/Shanghai": ("China Standard Time", "210"),
    "Asia/Chongqing": ("China Standard Time", "210"),
    "Asia/Harbin": ("China Standard Time", "210"),
    "Asia/Hong_Kong": ("China Standard Time", "210"),
    "Asia/Macau": ("China Standard Time", "210"),
    "Asia/Taipei": ("Taipei Standard Time", "220"),
    "Asia/Singapore": ("Singapore Standard Time", "215"),
    "Asia/Tokyo": ("Tokyo Standard Time", "235"),
    "Asia/Seoul": ("Korea Standard Time", "230"),
    "Asia/Kolkata": ("India Standard Time", "190"),
    "Asia/Calcutta": ("India Standard Time", "190"),
    "Asia/Dubai": ("Arabian Standard Time", "165"),
    "Asia/Bangkok": ("SE Asia Standard Time", "205"),
    "Asia/Jakarta": ("SE Asia Standard Time", "205"),
    "Australia/Sydney": ("AUS Eastern Standard Time", "255"),
    "Australia/Melbourne": ("AUS Eastern Standard Time", "255"),
    "Pacific/Auckland": ("New Zealand Standard Time", "290"),
    "Europe/London": ("GMT Standard Time", "085"),
    "Europe/Dublin": ("GMT Standard Time", "085"),
    "Europe/Paris": ("Romance Standard Time", "105"),
    "Europe/Madrid": ("Romance Standard Time", "105"),
    "Europe/Berlin": ("W. Europe Standard Time", "110"),
    "Europe/Amsterdam": ("W. Europe Standard Time", "110"),
    "Europe/Zurich": ("W. Europe Standard Time", "110"),
    "Europe/Rome": ("W. Europe Standard Time", "110"),
    "Europe/Stockholm": ("W. Europe Standard Time", "110"),
    "Europe/Warsaw": ("Central European Standard Time", "100"),
    "Europe/Moscow": ("Russian Standard Time", "145"),
    "America/Los_Angeles": ("Pacific Standard Time", "004"),
    "America/Vancouver": ("Pacific Standard Time", "004"),
    "America/Denver": ("Mountain Standard Time", "010"),
    "America/Phoenix": ("US Mountain Standard Time", "015"),
    "America/Chicago": ("Central Standard Time", "020"),
    "America/New_York": ("Eastern Standard Time", "035"),
    "America/Toronto": ("Eastern Standard Time", "035"),
    "America/Sao_Paulo": ("E. South America Standard Time", "065"),
    "Pacific/Honolulu": ("Hawaiian Standard Time", "002"),
    "America/Anchorage": ("Alaskan Standard Time", "003"),
}

WINDOWS_TZ_TO_XP_INDEX: Dict[str, str] = {
    win_tz: xp_idx for win_tz, xp_idx in IANA_TO_WINDOWS_TZ.values()
}


@dataclass(frozen=True)
class WindowsCapabilities:
    nt_version: NTVersion
    is_64bit: bool
    has_inbox_ahci: bool
    has_inbox_e1000: bool
    has_inbox_e1000e: bool
    has_inbox_xhci: bool
    has_inbox_nvme: bool
    has_wddm: bool
    supports_200_hidpi: bool
    allows_q35: bool
    supports_q35: bool
    supports_ovmf64: bool
    has_virtiofs: bool = False
    requires_tpm2: bool = False
    supports_tpm2: bool = False


@dataclass(frozen=True)
class WindowsHardwareProfile:
    guest: str
    arch: str
    nt_version: NTVersion
    build: str
    guest_version: str
    chipset: str
    storage_bus: str
    network_adapter: str
    audio_device: str
    windows_gpu: str
    firmware_source: str
    cpu_count: int
    memory_mib: int
    disk_gib: int
    modern_https: bool
    display_refresh_rate: str
    retina_enabled: bool
    auto_display_scaling: bool
    display_mode: str
    capabilities: WindowsCapabilities
    vram_mib: int = 2048
    shared_folder_backend: str = "auto"
    tpm_enabled: bool = False


def version_at_least_build(nt_version: NTVersion, min_build: int) -> bool:
    """True if nt_version reaches min_build (future NT major >= 11 satisfies all NT 5/6/10 cutoffs)."""
    return nt_version.major >= 11 or nt_version.build >= min_build


def resolve_auto_scaling_filter(
    nt_version: NTVersion,
    retina_enabled: bool,
    *,
    supports_metalfx: bool = True,
) -> str:
    """Resolve DisplayScalingFilter='auto' identically to VIMHostAudio.h / VIMWindowsProfiles.h."""
    if supports_metalfx:
        return "metalfx"
    if not retina_enabled or not version_at_least_build(nt_version, BUILD_WDDM):
        return "nearest"
    return "linear"


def host_physical_memory_mib() -> int:
    """Return host physical memory in MiB, isomorphic to VIMWindowsHostPhysicalMemoryMiB()."""
    try:
        if hasattr(os, "sysconf") and "SC_PAGE_SIZE" in os.sysconf_names and "SC_PHYS_PAGES" in os.sysconf_names:
            page_size = int(os.sysconf("SC_PAGE_SIZE"))
            phys_pages = int(os.sysconf("SC_PHYS_PAGES"))
            if page_size > 0 and phys_pages > 0:
                return (page_size * phys_pages) // (1024 * 1024)
    except (OSError, ValueError):
        pass
    try:
        libc = ctypes.CDLL(None)
        memsize = ctypes.c_uint64(0)
        size = ctypes.c_size_t(ctypes.sizeof(memsize))
        if (
            libc.sysctlbyname(b"hw.memsize", ctypes.byref(memsize), ctypes.byref(size), None, 0) == 0
            and memsize.value > 0
        ):
            return int(memsize.value // (1024 * 1024))
    except (OSError, AttributeError):
        pass
    return 8192


BUILD_WIN7_HIGH_VRAM = 7000  # Vista WDDM 1.0 WinSAT wraps at 4 GiB (0x1_0000_0000); cap < 7000 to 2048 MiB


def max_vram_mib(arch: str, host_memory_mib: Optional[int] = None, build: Optional[int] = None) -> int:
    """Compute maximum Windows Neptune VRAM (MiB), isomorphic to VIMWindowsMaxVRAMMiBForHostMemory."""
    if arch.strip().lower() != "x64":
        return 2048
    if build is not None and int(build) < BUILD_WIN7_HIGH_VRAM:
        return 2048
    host_mib = host_physical_memory_mib() if host_memory_mib is None else int(host_memory_mib)
    return 4096 if host_mib <= 8192 else 8192


def default_vram_mib(arch: str, host_memory_mib: Optional[int] = None, build: Optional[int] = None) -> int:
    """Compute default Windows Neptune VRAM (MiB), isomorphic to VIMWindowsDefaultVRAMMiBForHostMemory."""
    if arch.strip().lower() != "x64":
        return 2048
    if build is not None and int(build) < BUILD_WIN7_HIGH_VRAM:
        return 2048
    host_mib = host_physical_memory_mib() if host_memory_mib is None else int(host_memory_mib)
    return 2048 if host_mib <= 8192 else 4096


def validate_vram_mib(
    arch: str,
    vram_mib: int,
    host_memory_mib: Optional[int] = None,
    build: Optional[int] = None,
) -> None:
    if vram_mib not in VALID_VRAM_MIBS:
        raise ValueError(f"WindowsVRAMMiB ({vram_mib}) must be one of {', '.join(str(v) for v in VALID_VRAM_MIBS)}")
    if arch.strip().lower() != "x64" and vram_mib > 2048:
        raise ValueError(
            f"32-bit x86 Windows requires WindowsVRAMMiB == 2048 MiB (got {vram_mib} MiB; "
            "4/8 GB BAR4 exceeds 32-bit physical address space)."
        )
    if build is not None and int(build) < BUILD_WIN7_HIGH_VRAM and vram_mib > 2048:
        raise ValueError(
            f"Windows build {int(build)} (< {BUILD_WIN7_HIGH_VRAM}, Vista/earlier) requires "
            f"WindowsVRAMMiB == 2048 MiB (got {vram_mib} MiB; Vista WinSAT wraps at 4 GiB VRAM "
            "and disables Aero Glass)."
        )
    max_mib = max_vram_mib(arch, host_memory_mib, build=build)
    if vram_mib > max_mib:
        host_mib = host_physical_memory_mib() if host_memory_mib is None else int(host_memory_mib)
        raise ValueError(
            f"WindowsVRAMMiB ({vram_mib} MiB) exceeds maximum {max_mib} MiB allowed for "
            f"host physical memory ({host_mib} MiB)."
        )


def derive_capabilities(nt_version: NTVersion, arch: str) -> WindowsCapabilities:
    """Derive Windows in-box kernel & driver capabilities continuously from (major, minor, build) + arch."""
    is_64bit = arch.lower() == "x64"
    supports_ovmf64 = version_at_least_build(nt_version, BUILD_SUPPORTS_OVMF64) and is_64bit
    return WindowsCapabilities(
        nt_version=nt_version,
        is_64bit=is_64bit,
        has_inbox_ahci=version_at_least_build(nt_version, BUILD_INBOX_AHCI),
        has_inbox_e1000=version_at_least_build(nt_version, BUILD_INBOX_E1000),
        has_inbox_e1000e=version_at_least_build(nt_version, BUILD_INBOX_E1000E),
        has_inbox_xhci=version_at_least_build(nt_version, BUILD_INBOX_XHCI),
        has_inbox_nvme=version_at_least_build(nt_version, BUILD_INBOX_NVME),
        has_wddm=version_at_least_build(nt_version, BUILD_WDDM),
        supports_200_hidpi=version_at_least_build(nt_version, BUILD_WIN81_HIDPI),
        allows_q35=version_at_least_build(nt_version, BUILD_INBOX_AHCI),
        supports_q35=(version_at_least_build(nt_version, BUILD_SUPPORTS_Q35) and is_64bit),
        supports_ovmf64=supports_ovmf64,
        has_virtiofs=version_at_least_build(nt_version, BUILD_VIRTIOFS),
        requires_tpm2=(version_at_least_build(nt_version, BUILD_WIN11_MIN) and is_64bit),
        supports_tpm2=supports_ovmf64,
    )


def default_tpm_enabled(caps: WindowsCapabilities, firmware: str) -> bool:
    """Default virtual TPM 2.0 policy (isomorphic to VIMWindowsTPMEnabled with no explicit override)."""
    return firmware == "ovmf-x64" and caps.supports_tpm2 and caps.requires_tpm2


def default_hardware_profile(
    guest: str,
    arch: str,
    build_or_version: str = "",
    *,
    is_server: bool = False,
    has_efi_boot_x64: bool = True,
    host_memory_mib: Optional[int] = None,
) -> WindowsHardwareProfile:
    """Compute a Windows hardware and display profile from the NT version and architecture."""
    g = guest.strip().lower()
    a = arch.strip().lower()
    if g not in VALID_GUESTS:
        raise ValueError(f"Unsupported Windows guest family: {guest!r}")
    if a not in VALID_ARCHES:
        raise ValueError(f"Unsupported Windows architecture: {arch!r}")

    nt_ver = parse_nt_version(build_or_version, guest_hint=g, arch_hint=a)
    caps = derive_capabilities(nt_ver, a)
    b = nt_ver.build

    chipset = "q35" if caps.supports_q35 else "pc"
    if chipset == "q35" and version_at_least_build(nt_ver, BUILD_WIN10_RTM):
        storage_bus = "nvme"
    elif caps.has_inbox_ahci:
        storage_bus = "ahci"
    else:
        storage_bus = "ide"
    if caps.has_inbox_e1000e:
        network_adapter = "e1000e"
    elif caps.has_inbox_e1000:
        network_adapter = "e1000"
    else:
        network_adapter = "rtl8139"

    if not version_at_least_build(nt_ver, BUILD_INBOX_AHCI):
        audio_device = "ac97"
    elif not version_at_least_build(nt_ver, BUILD_INBOX_HDA):
        audio_device = "usb-audio"
    else:
        audio_device = "ich9-intel-hda" if chipset == "q35" else "intel-hda"

    # Retain the Aero Glass CLI's graphics defaults for reproducible runs.
    # Use --gpu vmware-svga to match the native ChimeraVM creation wizard.
    # - WindowsGPU: neptune for all WDDM guests (>= 6000; boots WinPE on BIOS VBE & OVMF GOP),
    #   vga (Bochs VBE / vagvbe.sys) for pre-WDDM (< 6000).
    # - Retina & 200% Auto Display Scaling: ON for 200%-capable Win8.1+ (>= 9600), OFF for < 9600.
    # - DisplayRefreshRate: 60 Hz for < 8102 (XP/Vista/Win7 pacing), auto (host ProMotion) for >= 8102.
    # - ModernHTTPSEnabled: Vista/Win7 only (6000..7601).
    windows_gpu = "neptune" if caps.has_wddm else "vga"

    if g == "winxp":
        # Match ChimeraVM's XP profile and 3 GiB low-memory split on both architectures.
        cpu_count, memory_mib, disk_gib = 2, 3072, 64 if caps.is_64bit else 32
    elif not caps.is_64bit and not version_at_least_build(nt_ver, BUILD_INBOX_AHCI):
        cpu_count, memory_mib, disk_gib = 2, 2048, 32
    elif not caps.is_64bit:
        cpu_count, memory_mib, disk_gib = 4, 3072, 64
    elif version_at_least_build(nt_ver, BUILD_MODERN_HEAVY):
        cpu_count, memory_mib, disk_gib = 6, 8192, 80
    else:
        cpu_count, memory_mib, disk_gib = 4, 4096, 64

    modern_https = nt_ver.major == 6 and 6000 <= b <= 7601
    refresh_rate = "auto" if version_at_least_build(nt_ver, BUILD_INBOX_XHCI) else "60"
    retina_enabled = caps.supports_200_hidpi
    auto_display_scaling = retina_enabled
    display_mode = "space" if retina_enabled else "scaled"
    vram_mib = default_vram_mib(a, host_memory_mib, build=b)
    firmware_source = "ovmf-x64" if (caps.supports_ovmf64 and has_efi_boot_x64) else "seabios"
    tpm_enabled = default_tpm_enabled(caps, firmware_source)

    return WindowsHardwareProfile(
        guest=g,
        arch=a,
        nt_version=nt_ver,
        build=str(b),
        guest_version=nt_ver.short_dotted(),
        chipset=chipset,
        storage_bus=storage_bus,
        network_adapter=network_adapter,
        audio_device=audio_device,
        windows_gpu=windows_gpu,
        firmware_source=firmware_source,
        cpu_count=cpu_count,
        memory_mib=memory_mib,
        disk_gib=disk_gib,
        modern_https=modern_https,
        display_refresh_rate=refresh_rate,
        retina_enabled=retina_enabled,
        auto_display_scaling=auto_display_scaling,
        display_mode=display_mode,
        capabilities=caps,
        vram_mib=vram_mib,
        shared_folder_backend="auto",
        tpm_enabled=tpm_enabled,
    )


def detect_host_iana_timezone() -> str:
    """Detect the macOS host IANA timezone name (e.g. Asia/Shanghai)."""
    try:
        real = os.path.realpath("/etc/localtime")
        marker = "/zoneinfo/"
        if marker in real:
            tz = real.split(marker, 1)[1].strip()
            if tz:
                return tz
    except OSError:
        pass
    return "UTC"


def resolve_timezone(tz_arg: Optional[str]) -> Tuple[str, str]:
    """Resolve an IANA or Windows timezone string to (Windows Registry TZ, NT5 numeric index)."""
    raw = (tz_arg or "").strip() or detect_host_iana_timezone()
    if raw in IANA_TO_WINDOWS_TZ:
        return IANA_TO_WINDOWS_TZ[raw]
    if raw in WINDOWS_TZ_TO_XP_INDEX:
        return raw, WINDOWS_TZ_TO_XP_INDEX[raw]
    if "Standard Time" in raw or raw == "UTC":
        return raw, "085"
    return "UTC", "085"


def validate_vm_name(name: str) -> str:
    cleaned = name.strip()
    if (
        not cleaned
        or len(cleaned) > 200
        or cleaned in (".", "..")
        or any(ch in cleaned for ch in ("/", ":", "\x00"))
    ):
        raise ValueError(f"Invalid VM name: {name!r}")
    return cleaned


def sanitize_computer_name(name: str, fallback: str = "VAG-WINDOWS") -> str:
    """Produce a valid Windows NetBIOS computer name (1..15 ASCII alnum/hyphen chars)."""
    alnum = re.sub(r"[^A-Za-z0-9-]+", "-", name).strip("-")
    if not alnum:
        alnum = fallback
    alnum = alnum[:15].rstrip("-")
    if not alnum or alnum.isdigit():
        alnum = f"VAG-{alnum}"[:15].rstrip("-")
    return alnum.upper()


def sanitize_ascii_field(value: str, fallback: str) -> str:
    cleaned = "".join(ch for ch in value if 32 <= ord(ch) < 127 and ch not in ('"', "\r", "\n"))
    return cleaned.strip() or fallback


def validate_memory_mib(arch: str, memory_mib: int) -> None:
    if memory_mib < MIN_MEMORY_MIB:
        raise ValueError(f"MemoryMiB ({memory_mib}) must be >= {MIN_MEMORY_MIB} MiB")
    if arch == "x86":
        if memory_mib >= X86_MAX_MEMORY_MIB_EXCLUSIVE:
            raise ValueError(
                f"32-bit x86 Windows requires MemoryMiB < {X86_MAX_MEMORY_MIB_EXCLUSIVE} MiB "
                f"(got {memory_mib} MiB; recommended 3072 MiB or 2048 MiB for XP/Win2k to avoid QEMU pc_piix 32-bit hole truncation)."
            )
    elif memory_mib > MAX_X64_MEMORY_MIB:
        raise ValueError(f"MemoryMiB ({memory_mib}) exceeds maximum {MAX_X64_MEMORY_MIB} MiB")


def resolve_product_key(
    guest: str,
    sku_id: str,
    channel: str,
    vl: Optional[int],
    user_key: Optional[str],
    *,
    build: int = 0,
    is_preview: bool = False,
    is_server: bool = False,
) -> str:
    """Determine ProductKey for Autounattend.xml (user override -> Generic Key/GVLK -> empty)."""
    if user_key is not None and user_key.strip():
        return user_key.strip().upper()
    # Server SKUs, Longhorn, Win7, and pre-Win8 RTM previews use empty key (Vista 6000..6003 client
    # strictly requires a non-activatable setup key in WinPE so unattended install does not pause).
    sku = sku_id.strip().lower()
    if is_server or "server" in sku:
        return ""
    is_vista_release = (6000 <= build <= 6003) or (build == 0 and guest == "vista")
    if not is_vista_release and (build > 0 and build < 9200):
        return ""
    key_family = guest
    if build >= BUILD_WIN11_MIN:
        key_family = "win11"
    elif build >= 10240:
        key_family = "win10"
    elif build >= 9600:
        key_family = "win81"
    elif build >= 9200:
        key_family = "win8"
    elif is_vista_release:
        key_family = "vista"
    if is_preview and key_family not in ("win10", "win11"):
        return ""

    table = GENERIC_INSTALL_KEYS.get(key_family)
    if not table:
        return ""
    is_vl = (vl == 1) or (channel.strip().lower() == "volume")
    primary = "volume" if is_vl else "retail"
    secondary = "retail" if is_vl else "volume"
    for bucket in (primary, secondary):
        keys = table.get(bucket, {})
        if sku in keys:
            return keys[sku]
        for k_sku, k_val in keys.items():
            if sku.startswith(k_sku):
                return k_val
    return (
        table.get(primary, {}).get("professional")
        or table.get(primary, {}).get("ultimate")
        or table.get(primary, {}).get("business")
        or ""
    )


def resolve_input_locale(default_lang: str, override: Optional[str], add_us_keyboard: bool) -> str:
    if override and override.strip():
        base = override.strip()
    else:
        base = BCP47_INPUT_LOCALE.get(default_lang.strip().lower(), "0409:00000409")
    if add_us_keyboard and "0409:00000409" not in base.lower():
        return f"{base};0409:00000409"
    return base


def _xe(text: str) -> str:
    return xml_escape.escape(text, {'"': "&quot;", "'": "&apos;"})


_RESERVED_WINDOWS_USERNAMES = frozenset(
    {
        "administrator",
        "guest",
        "defaultaccount",
        "wdagutilityaccount",
        "homegroupuser$",
        "system",
        "local service",
        "network service",
        "anonymous logon",
        "everyone",
        "creator owner",
        "users",
        "administrators",
        "none",
        # Profile directory collisions under C:\Users\ (P1-5)
        "default",
        "default user",
        "public",
        "all users",
    }
)

_DOS_DEVICE_NAMES = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)


def validate_windows_username(raw: str) -> str:
    """Validate Windows local username (1-20 ASCII [A-Za-z0-9._- ] matching VIMWindowsValidateUsername)."""
    if raw is None:
        raise ValueError("Username cannot be empty.")
    for ch in raw:
        o = ord(ch)
        if o < 0x20 or o >= 0x7F:
            raise ValueError(
                "Use English letters, numbers, spaces, dots, hyphens, or underscores (max 20 characters)."
            )
    trimmed = raw.strip(" ")
    if not trimmed:
        raise ValueError("Username cannot be empty.")
    if len(trimmed) > 20:
        raise ValueError("Username must be 20 characters or fewer.")
    if trimmed.endswith("."):
        raise ValueError("Username cannot end with a period.")
    if not re.fullmatch(r"[A-Za-z0-9._ -]+", trimmed):
        raise ValueError(
            "Use English letters, numbers, spaces, dots, hyphens, or underscores (max 20 characters)."
        )
    if all(ch in ". " for ch in trimmed):
        raise ValueError("Username cannot consist only of dots or spaces.")
    lower = trimmed.lower()
    if lower in _RESERVED_WINDOWS_USERNAMES:
        raise ValueError(f"Username {trimmed!r} is reserved by Windows.")
    stem = lower.split(".", 1)[0]
    if lower in _DOS_DEVICE_NAMES or stem in _DOS_DEVICE_NAMES:
        raise ValueError(f"Username {trimmed!r} is a reserved Windows device name.")
    return trimmed


def validate_windows_password(password: Optional[str], *, is_nt5: bool = False) -> str:
    """Validate optional Windows password (<= 127 UTF-16 code units, no NUL/CR/LF)."""
    pw = password or ""
    if not pw:
        return ""
    if len(pw.encode("utf-16-le")) // 2 > 127:
        raise ValueError("Password must be 127 characters or fewer.")
    if "\x00" in pw or "\r" in pw or "\n" in pw:
        raise ValueError("Password cannot contain line breaks or NUL characters.")
    if is_nt5:
        for ch in pw:
            o = ord(ch)
            if o < 0x20 or o > 0x7E or ch == '"':
                raise ValueError(
                    "Windows XP passwords must use printable ASCII characters without quotes."
                )
    return pw


def normalize_product_key(raw: Optional[str]) -> str:
    """Normalize optional 25-char product key to XXXXX-XXXXX-XXXXX-XXXXX-XXXXX (empty = '')."""
    s = (raw or "").strip()
    if not s:
        return ""
    alnum = re.sub(r"[-\s]+", "", s).upper()
    if not re.fullmatch(r"[A-Z0-9]{25}", alnum):
        raise ValueError(
            "Product key must be 25 letters and numbers (XXXXX-XXXXX-XXXXX-XXXXX-XXXXX)."
        )
    return "-".join(alnum[i : i + 5] for i in range(0, 25, 5))


def should_enable_aero_for_edition(
    guest: str, build: int, edition_id: str = "", is_server: bool = False
) -> bool:
    """Mirror VIMWindowsShouldEnableAeroForEdition (Vista/Win7 client SKUs excl. Starter/HomeBasic)."""
    if is_server:
        return False
    sku = (edition_id or "").lower()
    if "server" in sku:
        return False
    vista_or_win7 = (6000 <= build <= 7601) or (build == 0 and guest in ("vista", "win7"))
    if not vista_or_win7:
        return False
    if sku.startswith("starter") or sku.startswith("homebasic"):
        return False
    return True


def encode_autounattend_password(password: str) -> Tuple[str, bool]:
    """Return (encoded_value, is_plain_text) matching Microsoft Unattend spec & VIMWindowsProfiles.h."""
    if not password:
        return "", True
    b64 = base64.b64encode((password + "Password").encode("utf-16-le")).decode("ascii")
    return b64, False


def _exclude_from_backup(path: Path) -> None:
    """Best-effort macOS Time Machine exclusion (equivalent to NSURLIsExcludedFromBackupKey=@YES)."""
    if sys.platform != "darwin":
        return
    try:
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        libc.setxattr.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_uint32,
            ctypes.c_int,
        ]
        libc.setxattr.restype = ctypes.c_int
        payload = plistlib.dumps("com.apple.backupd", fmt=plistlib.FMT_BINARY)
        libc.setxattr(
            os.fsencode(str(path)),
            b"com.apple.metadata:com_apple_backup_excludeItem",
            payload,
            len(payload),
            0,
            0,
        )
    except Exception:
        pass


def _write_protected_bytes(target: Path, data: bytes) -> None:
    """Zero-TOCTOU atomic write with 0600 permissions + macOS Time Machine exclusion."""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.parent / f".{target.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    fd = os.open(str(tmp_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(data):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write")
            written += n
    except Exception:
        os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise
    else:
        os.close(fd)
    os.replace(tmp_path, target)
    os.chmod(target, 0o600)
    _exclude_from_backup(target)


def build_autounattend_xml(
    *,
    guest: str,
    arch: str,
    image_index: int,
    winpe_lang: str,
    install_lang: str,
    input_locale: str,
    system_locale: str,
    user_locale: str,
    windows_timezone: str,
    username: str,
    password: str,
    computer_name: str,
    product_key: str,
    firmware: str,
    build: Optional[int] = None,
    nt_version: Optional[NTVersion] = None,
    has_winpe_drivers: bool = False,
    auto_logon: bool = True,
    tpm_enabled: Optional[bool] = None,
    memory_mib: Optional[int] = None,
    disk_gib: Optional[int] = None,
) -> bytes:
    """Generate a UTF-8 (strictly NO BOM) multilingual Autounattend.xml driven by continuous NT version."""
    if nt_version is not None:
        nt_ver = nt_version
    else:
        nt_ver = parse_nt_version(str(build) if build else "", guest_hint=guest, arch_hint=arch)
    if not version_at_least_build(nt_ver, 5048):
        raise ValueError(
            f"Autounattend.xml requires WIM-era Windows Setup (build >= 5048); got guest={guest!r}, version={nt_ver.short_dotted()}"
        )
    if firmware not in VALID_FIRMWARE_SOURCES:
        raise ValueError(f"Unsupported firmware: {firmware!r}")
    if firmware == "ovmf-x64" and arch != "x64":
        raise ValueError("UEFI/GPT (ovmf-x64) requires x64 architecture")

    xml_arch = "amd64" if arch == "x64" else "x86"
    use_gpt = firmware == "ovmf-x64"
    target_partition_id = 3 if use_gpt else 1

    if use_gpt:
        disk_partitions_xml = """          <CreatePartitions>
            <CreatePartition wcm:action="add">
              <Order>1</Order>
              <Type>EFI</Type>
              <Size>260</Size>
            </CreatePartition>
            <CreatePartition wcm:action="add">
              <Order>2</Order>
              <Type>MSR</Type>
              <Size>16</Size>
            </CreatePartition>
            <CreatePartition wcm:action="add">
              <Order>3</Order>
              <Type>Primary</Type>
              <Extend>true</Extend>
            </CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add">
              <Order>1</Order>
              <PartitionID>1</PartitionID>
              <Format>FAT32</Format>
              <Label>System</Label>
            </ModifyPartition>
            <ModifyPartition wcm:action="add">
              <Order>2</Order>
              <PartitionID>3</PartitionID>
              <Format>NTFS</Format>
              <Label>Windows</Label>
              <Letter>C</Letter>
            </ModifyPartition>
          </ModifyPartitions>"""
    else:
        disk_partitions_xml = """          <CreatePartitions>
            <CreatePartition wcm:action="add">
              <Order>1</Order>
              <Type>Primary</Type>
              <Extend>true</Extend>
            </CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add">
              <Order>1</Order>
              <PartitionID>1</PartitionID>
              <Active>true</Active>
              <Format>NTFS</Format>
              <Label>Windows</Label>
              <Letter>C</Letter>
            </ModifyPartition>
          </ModifyPartitions>"""

    driver_component_xml = ""
    if has_winpe_drivers:
        driver_component_xml = f"""
    <component name="Microsoft-Windows-PnpCustomizationsWinPE" processorArchitecture="{xml_arch}" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <DriverPaths>
        <PathAndCredentials wcm:keyValue="1" wcm:action="add">
          <Path>$WinPEDriver$</Path>
        </PathAndCredentials>
      </DriverPaths>
    </component>"""

    # Windows 11 (21996+ and future): Raptor Lake CPU passes hwreqchk.dll natively
    # (NEVER emit BypassCPUCheck). Blank OVMF_VARS.fd + OVMF TPM2_ENABLE=TRUE passes Secure Boot
    # capability and TPM 2.0 checks natively — emit LabConfig bypasses ONLY when explicitly
    # configured below Windows 11 hardware minimums (SeaBIOS, --no-tpm, < 4096 MiB RAM, < 64 GiB disk).
    effective_tpm = use_gpt if tpm_enabled is None else (use_gpt and bool(tpm_enabled))
    winpe_run_sync_xml = ""
    bypass_values: List[str] = []
    if version_at_least_build(nt_ver, BUILD_WIN11_MIN):
        if not use_gpt or not effective_tpm:
            bypass_values.append("BypassTPMCheck")
        if not use_gpt:
            bypass_values.append("BypassSecureBootCheck")
        if memory_mib is not None and memory_mib < 4096:
            bypass_values.append("BypassRAMCheck")
        if disk_gib is not None and disk_gib < 64:
            bypass_values.append("BypassStorageCheck")
    if bypass_values:
        cmds = "\n".join(
            f"""        <RunSynchronousCommand wcm:action="add">
          <Order>{order}</Order>
          <Description>Win11 LabConfig {val}</Description>
          <Path>reg add HKLM\\SYSTEM\\Setup\\LabConfig /v {val} /t REG_DWORD /d 1 /f</Path>
        </RunSynchronousCommand>"""
            for order, val in enumerate(bypass_values, start=1)
        )
        winpe_run_sync_xml = f"""
      <RunSynchronous>
{cmds}
      </RunSynchronous>"""

    # Strictly scope <OOBE> elements by continuous NT build milestones:
    # - < 7600 (Longhorn/Vista) MUST NOT include HideWirelessSetupInOOBE
    # - < 8102 (Longhorn/Vista/Win7) MUST NOT include HideOEMRegistrationScreen /
    #   HideOnlineAccountScreens / HideLocalAccountScreen (oobeldr.exe 0x80220001),
    #   and uses standard Vista/Win7 SkipMachineOOBE + SkipUserOOBE so retail media
    #   with no product key completes OOBE cleanly without pausing on the key prompt.
    # - >= 10240 (Win10/Win11+) omits deprecated NetworkLocation
    oobe_lines = [
        "        <HideEULAPage>true</HideEULAPage>",
    ]
    if version_at_least_build(nt_ver, BUILD_OOBE_ONLINE_HIDE):
        oobe_lines.append("        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>")
    if version_at_least_build(nt_ver, BUILD_OOBE_WIRELESS):
        oobe_lines.append("        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>")
    if not version_at_least_build(nt_ver, BUILD_OOBE_NO_NETLOC):
        oobe_lines.append("        <NetworkLocation>Work</NetworkLocation>")
    oobe_lines.append("        <ProtectYourPC>3</ProtectYourPC>")
    if not version_at_least_build(nt_ver, BUILD_OOBE_ONLINE_HIDE):
        oobe_lines.append("        <SkipMachineOOBE>true</SkipMachineOOBE>")
        oobe_lines.append("        <SkipUserOOBE>true</SkipUserOOBE>")
    else:
        oobe_lines.append("        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>")
        oobe_lines.append("        <HideLocalAccountScreen>true</HideLocalAccountScreen>")
    oobe_xml = "\n".join(oobe_lines)

    specialize_cmds = []
    if version_at_least_build(nt_ver, BUILD_OOBE_NO_NETLOC):
        # Ensures offline local account creation in Win11 OOBE; harmless on Win10.
        specialize_cmds.append(
            (
                "Ensure offline local account OOBE policy",
                r"reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE /v BypassNRO /t REG_DWORD /d 1 /f",
            )
        )
    # Stage Express payload + tools locally as NT AUTHORITY\SYSTEM during specialize and
    # register a battery-safe S-1-5-18 ONLOGON scheduled task (+ SetupComplete.cmd hook).
    # P0-1: Copy stage-express.cmd to local disk FIRST before invoking it so early optical
    # media retirement can never truncate an in-flight batch file read.
    # Split into 2 ordered commands so every <Path> stays well below Microsoft's 259-char
    # (MAX_PATH - 1) Microsoft-Windows-Deployment/RunSynchronousCommand/Path XSD limit.
    copy_stage_cmd = (
        'cmd /c "for %d in (D E F G H I J) do @if exist %d:\\VAG_EXPRESS.TAG '
        '(md %SystemDrive%\\vag\\express 2>nul '
        '& copy /y %d:\\express\\stage-express.cmd %SystemDrive%\\vag\\express\\stage-express.cmd >nul)"'
    )
    run_stage_cmd = (
        'cmd /c "for %d in (D E F G H I J) do @if exist %d:\\VAG_EXPRESS.TAG '
        'call %SystemDrive%\\vag\\express\\stage-express.cmd %d:"'
    )
    specialize_cmds.append(("Copy Virtual Aero Glass Express Staging Script", copy_stage_cmd))
    specialize_cmds.append(("Stage Virtual Aero Glass Express Post-Install", run_stage_cmd))
    specialize_cmd_xml = "\n".join(
        f"""        <RunSynchronousCommand wcm:action="add">
          <Order>{idx}</Order>
          <Description>{_xe(desc)}</Description>
          <Path>{_xe(path_cmd)}</Path>
        </RunSynchronousCommand>"""
        for idx, (desc, path_cmd) in enumerate(specialize_cmds, start=1)
    )
    specialize_extra_xml = f"""
    <component name="Microsoft-Windows-Deployment" processorArchitecture="{xml_arch}" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <RunSynchronous>
{specialize_cmd_xml}
      </RunSynchronous>
    </component>"""

    # Split into 2 ordered SynchronousCommand entries so every <CommandLine> stays well
    # below Microsoft's 259-char (MAX_PATH - 1) FirstLogonCommands/CommandLine XSD limit.
    first_logon_fallback_cmd = (
        'cmd /c "if not exist %SystemDrive%\\vag\\express\\post-install.cmd '
        'for %d in (D E F G H I J) do @if exist %d:\\VAG_EXPRESS.TAG '
        'call %d:\\express\\stage-express.cmd %d:"'
    )
    first_logon_run_cmd = (
        'cmd /c "if exist %SystemDrive%\\vag\\express\\post-install.cmd '
        'call %SystemDrive%\\vag\\express\\post-install.cmd %SystemDrive%\\vag"'
    )

    # <RequiresUserInput> under FirstLogonCommands/SynchronousCommand was added in Windows 7 (7600);
    # Vista oobeldr.exe rejects it as an undefined setting in Microsoft-Windows-Shell-Setup.
    requires_user_input_xml = (
        "\n          <RequiresUserInput>false</RequiresUserInput>"
        if version_at_least_build(nt_ver, BUILD_OOBE_WIRELESS)
        else ""
    )

    encoded_pass, pass_plain = encode_autounattend_password(password)
    plain_tag = "true" if pass_plain else "false"
    # P1-4: Temporary LogonCount=8 bridge when password is non-empty and AutoLogon is OFF;
    # vag-agent --finalize-express disables AutoAdminLogon and clears LSA Secret on completion.
    logon_count = 9999999 if (not password or auto_logon) else 8

    xml_str = f"""<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend"
          xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State"
          xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="{xml_arch}" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <SetupUILanguage>
        <UILanguage>{_xe(winpe_lang)}</UILanguage>
      </SetupUILanguage>
      <InputLocale>{_xe(input_locale)}</InputLocale>
      <SystemLocale>{_xe(system_locale)}</SystemLocale>
      <UILanguage>{_xe(install_lang)}</UILanguage>
      <UserLocale>{_xe(user_locale)}</UserLocale>
    </component>{driver_component_xml}
    <component name="Microsoft-Windows-Setup" processorArchitecture="{xml_arch}" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <DiskConfiguration>
        <Disk wcm:action="add">
          <DiskID>0</DiskID>
          <WillWipeDisk>true</WillWipeDisk>
{disk_partitions_xml}
        </Disk>
        <WillShowUI>OnError</WillShowUI>
      </DiskConfiguration>
      <ImageInstall>
        <OSImage>
          <InstallFrom>
            <MetaData wcm:action="add">
              <Key>/IMAGE/INDEX</Key>
              <Value>{image_index}</Value>
            </MetaData>
          </InstallFrom>
          <InstallTo>
            <DiskID>0</DiskID>
            <PartitionID>{target_partition_id}</PartitionID>
          </InstallTo>
          <WillShowUI>OnError</WillShowUI>
        </OSImage>
      </ImageInstall>
      <UserData>
        <AcceptEula>true</AcceptEula>
        <FullName>{_xe(username)}</FullName>
        <Organization>Virtual Aero Glass</Organization>
        <ProductKey>
          <Key>{_xe(product_key)}</Key>
          <WillShowUI>OnError</WillShowUI>
        </ProductKey>
      </UserData>{winpe_run_sync_xml}
    </component>
  </settings>
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="{xml_arch}" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>{_xe(computer_name)}</ComputerName>
      <TimeZone>{_xe(windows_timezone)}</TimeZone>
    </component>{specialize_extra_xml}
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="{xml_arch}" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <InputLocale>{_xe(input_locale)}</InputLocale>
      <SystemLocale>{_xe(system_locale)}</SystemLocale>
      <UILanguage>{_xe(install_lang)}</UILanguage>
      <UserLocale>{_xe(user_locale)}</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="{xml_arch}" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <OOBE>
{oobe_xml}
      </OOBE>
      <UserAccounts>
        <LocalAccounts>
          <LocalAccount wcm:action="add">
            <Name>{_xe(username)}</Name>
            <DisplayName>{_xe(username)}</DisplayName>
            <Group>Administrators</Group>
            <Password>
              <Value>{_xe(encoded_pass)}</Value>
              <PlainText>{plain_tag}</PlainText>
            </Password>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
      <AutoLogon>
        <Enabled>true</Enabled>
        <LogonCount>{logon_count}</LogonCount>
        <Username>{_xe(username)}</Username>
        <Password>
          <Value>{_xe(encoded_pass)}</Value>
          <PlainText>{plain_tag}</PlainText>
        </Password>
      </AutoLogon>
      <FirstLogonCommands>
        <SynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Description>Fallback Stage Virtual Aero Glass Express</Description>
          <CommandLine>{_xe(first_logon_fallback_cmd)}</CommandLine>{requires_user_input_xml}
        </SynchronousCommand>
        <SynchronousCommand wcm:action="add">
          <Order>2</Order>
          <Description>Virtual Aero Glass Express Post-Install</Description>
          <CommandLine>{_xe(first_logon_run_cmd)}</CommandLine>{requires_user_input_xml}
        </SynchronousCommand>
      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
"""
    raw = xml_str.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
    assert not raw.startswith(b"\xef\xbb\xbf"), "Autounattend.xml must NOT contain UTF-8 BOM"
    return raw


def requires_prealigned_mbr(caps: WindowsCapabilities) -> bool:
    """Return True for NT 5.x / pre-reset Longhorn guests whose Setup aligns at LBA 63."""
    return not caps.has_inbox_ahci


def _encode_mbr_chs(lba: int) -> bytes:
    """Encode an LBA into 3-byte MBR CHS (255 heads x 63 sectors/track, LBA-saturated)."""
    sectors_per_cyl = 255 * 63
    cyl = lba // sectors_per_cyl
    if cyl >= 1024:
        return bytes((0xFE, 0xFF, 0xFF))
    rem = lba % sectors_per_cyl
    head = rem // 63
    sector = (rem % 63) + 1
    return bytes((head & 0xFF, (sector & 0x3F) | ((cyl >> 2) & 0xC0), cyl & 0xFF))


@dataclass(frozen=True)
class AlignedFAT32Layout:
    start_lba: int
    sector_count: int
    sectors_per_cluster: int
    reserved_sectors: int
    fat_sectors: int
    cluster_count: int
    fat1_lba: int
    fat2_lba: int
    total_sectors: int


def compute_aligned_fat32_layout(disk_gib: int) -> AlignedFAT32Layout:
    """Compute cylinder-safe, 4 KiB-aligned FAT32 geometry starting at LBA 2048 (1 MiB).

    Clamps Partition 1 inside whole 255x63 cylinders so Windows XP USETUP.EXE never sees
    Partition 1 exceed Disk 0, and rounds BPB_FATSz32 up to a multiple of 8 sectors with
    SecPerClus >= 8 so FileSystem=ConvertNTFS (AUTOCONV.EXE) preserves 4 KiB NTFS clusters.
    """
    if disk_gib <= 0:
        raise ValueError(f"disk_gib must be positive, got {disk_gib}")
    start_lba = 2048
    sectors_per_gib = 2097152  # 1 GiB / 512 B
    sectors_per_cyl = 255 * 63  # 16065
    total_sectors = 0xFFFFFFFF if disk_gib >= 2048 else disk_gib * sectors_per_gib
    cyl_aligned_end = (total_sectors // sectors_per_cyl) * sectors_per_cyl
    if cyl_aligned_end <= start_lba:
        raise ValueError(f"disk_gib too small for LBA 2048 alignment: {disk_gib}")
    sector_count = (cyl_aligned_end - start_lba) & ~7
    if sector_count <= 0:
        raise ValueError(f"disk_gib too small for LBA 2048 alignment: {disk_gib}")

    if disk_gib <= 8:
        spc = 8
    elif disk_gib <= 16:
        spc = 16
    elif disk_gib <= 32:
        spc = 32
    else:
        spc = 64

    rsvd = 32
    num_fats = 2
    tmp1 = sector_count - rsvd
    tmp2 = 128 * spc + 1
    fat_sz = ((tmp1 + tmp2 - 1) // tmp2 + 7) & ~7
    while True:
        data_sectors = sector_count - rsvd - num_fats * fat_sz
        if data_sectors <= 0:
            raise ValueError(f"disk_gib too small for FAT32 volume: {disk_gib}")
        clusters = data_sectors // spc
        if clusters + 2 <= fat_sz * 128:
            break
        fat_sz += 8
    if clusters < 65525 or clusters > 0x0FFFFFF4 or fat_sz > 0xFFFFFFFF:
        raise ValueError(f"FAT32 cluster count out of spec ({clusters}) for {disk_gib} GiB")

    fat1_lba = start_lba + rsvd
    fat2_lba = fat1_lba + fat_sz
    return AlignedFAT32Layout(
        start_lba=start_lba,
        sector_count=sector_count,
        sectors_per_cluster=spc,
        reserved_sectors=rsvd,
        fat_sectors=fat_sz,
        cluster_count=clusters,
        fat1_lba=fat1_lba,
        fat2_lba=fat2_lba,
        total_sectors=total_sectors,
    )


def build_aligned_mbr_bytes(disk_gib: int) -> bytes:
    """Build a 512-byte MBR with a single inactive FAT32 LBA (0x0C) partition at LBA 2048.

    Leaving partition status at 0x00 lets Windows XP BOOTFIX.BIN boot straight from the
    installer ISO without prompting on first boot; text-mode Setup marks it active (0x80)
    before rebooting.
    """
    layout = compute_aligned_fat32_layout(disk_gib)
    end_lba = layout.start_lba + layout.sector_count - 1

    mbr = bytearray(512)
    entry = bytearray(16)
    entry[0] = 0x00  # Inactive so BOOTFIX.BIN does not prompt on first CD boot
    entry[1:4] = _encode_mbr_chs(layout.start_lba)
    entry[4] = 0x0C  # FAT32 (LBA) for unattended XP selection + FileSystem=ConvertNTFS
    entry[5:8] = _encode_mbr_chs(end_lba)
    struct.pack_into("<II", entry, 8, layout.start_lba, layout.sector_count)
    mbr[446:462] = entry
    mbr[510] = 0x55
    mbr[511] = 0xAA
    return bytes(mbr)


def write_aligned_fat32_seed_image(path: Path, disk_gib: int, *, full_size: bool = False) -> AlignedFAT32Layout:
    """Write a sparse raw seed image containing the pre-aligned MBR + valid empty FAT32 volume."""
    layout = compute_aligned_fat32_layout(disk_gib)
    mbr = build_aligned_mbr_bytes(disk_gib)

    vbr = bytearray(512)
    vbr[0:3] = b"\xEB\x58\x90"
    vbr[3:11] = b"MSWIN4.1"
    struct.pack_into(
        "<HBHBHHBHHHII",
        vbr,
        11,
        512,
        layout.sectors_per_cluster,
        layout.reserved_sectors,
        2,
        0,
        0,
        0xF8,
        0,
        63,
        255,
        layout.start_lba,
        layout.sector_count,
    )
    struct.pack_into("<IHHIHH", vbr, 36, layout.fat_sectors, 0, 0, 2, 1, 6)
    struct.pack_into("<BBBI11s8s", vbr, 64, 0x80, 0x00, 0x29, 0x20485850, b"NO NAME    ", b"FAT32   ")
    vbr[510:512] = b"\x55\xAA"

    fsi = bytearray(512)
    struct.pack_into("<I", fsi, 0, 0x41615252)
    struct.pack_into("<III", fsi, 484, 0x61417272, layout.cluster_count - 1, 3)
    struct.pack_into("<I", fsi, 508, 0xAA550000)

    fat0 = bytearray(512)
    struct.pack_into("<III", fat0, 0, 0x0FFFFFF8, 0x0FFFFFFF, 0x0FFFFFFF)

    with open(path, "wb") as f:
        for lba, sec in (
            (0, mbr),
            (layout.start_lba, vbr),
            (layout.start_lba + 1, fsi),
            (layout.start_lba + 6, vbr),
            (layout.start_lba + 7, fsi),
            (layout.fat1_lba, fat0),
            (layout.fat2_lba, fat0),
        ):
            f.seek(lba * 512)
            f.write(sec)
        if full_size:
            f.truncate(layout.total_sectors * 512)
    return layout


def build_xp_winnt_sif(
    *,
    language_group: str,
    locale_hex: str,
    input_locale: str,
    xp_timezone_index: str,
    full_name: str,
    computer_name: str,
    product_key: Optional[str] = None,
    build: int = 2600,
) -> bytes:
    """Generate pure-ASCII CRLF (no BOM) WINNT.SIF for NT 5.x (Win2k, XP x86/x64, Server 2003)."""
    clean_key = (product_key or "").strip().upper()
    unattend_mode = "FullUnattended" if clean_key else "DefaultHide"
    ascii_name = sanitize_ascii_field(full_name, "User")
    ascii_comp = sanitize_computer_name(computer_name, "VAG-WINXP")
    is_win2k_class = build < 2600

    data_lines = [
        "[Data]",
        "    AutoPartition=1",
        '    MsDosInitiated="0"',
        '    UnattendedInstall="Yes"',
    ]
    if not is_win2k_class:
        data_lines.append("    AutomaticUpdates=no")

    unattended_lines = [
        "[Unattended]",
        f"    UnattendMode={unattend_mode}",
        "    OemSkipEula=Yes",
        "    OemPreinstall=No",
        r"    TargetPath=\WINNT" if is_win2k_class else r"    TargetPath=\WINDOWS",
        "    Repartition=No",
        "    FileSystem=ConvertNTFS",
        '    WaitForReboot="No"',
        "    DriverSigningPolicy=Ignore",
    ]
    if not is_win2k_class:
        unattended_lines.append('    UnattendSwitch="yes"')
        unattended_lines.append("    NonDriverSigningPolicy=Ignore")

    gui_lines = [
        "[GuiUnattended]",
        "    AdminPassword=*",
        "    EncryptedAdminPassword=NO",
        "    AutoLogon=Yes",
        "    AutoLogonCount=999",
        "    OEMSkipRegional=1",
        f"    TimeZone={xp_timezone_index}",
    ]
    if not is_win2k_class:
        gui_lines.insert(6, "    OEMSkipWelcome=1")

    user_data_lines = []
    if clean_key:
        user_data_lines.append(f'    ProductKey="{clean_key}"')
    user_data_lines.extend(
        [
            f'    FullName="{ascii_name}"',
            '    OrgName="VirtualAeroGlass"',
            f"    ComputerName={ascii_comp}",
        ]
    )

    lines = [
        ";SetupMgrTag",
        *data_lines,
        "",
        *unattended_lines,
        "",
        *gui_lines,
        "",
        "[UserData]",
        *user_data_lines,
        "",
        "[Display]",
        "    BitsPerPel=32",
        "    Xresolution=1280",
        "    YResolution=800",
        "    Vrefresh=60",
        "",
        "[RegionalSettings]",
        f"    LanguageGroup={language_group}",
        f"    SystemLocale={locale_hex}",
        f"    UserLocale={locale_hex}",
        f"    InputLocale={input_locale}",
        "",
        "[Identification]",
        "    JoinWorkgroup=WORKGROUP",
        "",
        "[Networking]",
        "    InstallDefaultComponents=Yes",
        "",
        "[GuiRunOnce]",
        (
            '    Command0="cmd /c for %d in (D E F G H I) do @if exist %d:\\VAG_EXPRESS.TAG '
            '%d:\\express\\xp-post-install.cmd %d:"'
        ),
        "",
    ]
    text = "\r\n".join(lines)
    raw = text.encode("ascii")
    assert not raw.startswith(b"\xef\xbb\xbf"), "WINNT.SIF must NOT contain BOM"
    return raw


# --- Pure Python In-Memory 1.44 MB FAT12 Floppy Builder (Zero mtools / Zero mount) ---

FAT12_SECTOR_SIZE = 512
FAT12_TOTAL_SECTORS = 2880
FAT12_IMAGE_SIZE = FAT12_SECTOR_SIZE * FAT12_TOTAL_SECTORS  # 1,474,560 bytes
FAT12_SECTORS_PER_FAT = 9
FAT12_NUM_FATS = 2
FAT12_ROOT_ENTRIES = 224
FAT12_ROOT_START_SECTOR = 1 + FAT12_NUM_FATS * FAT12_SECTORS_PER_FAT  # 19
FAT12_ROOT_SECTORS = (FAT12_ROOT_ENTRIES * 32) // FAT12_SECTOR_SIZE  # 14
FAT12_DATA_START_SECTOR = FAT12_ROOT_START_SECTOR + FAT12_ROOT_SECTORS  # 33
FAT12_MAX_DATA_CLUSTERS = FAT12_TOTAL_SECTORS - FAT12_DATA_START_SECTOR  # 2847


def _encode_83_name(filename: str) -> bytes:
    """Convert an 8.3 ASCII filename to 11-byte FAT directory entry name."""
    upper = filename.upper()
    if "/" in upper or "\\" in upper:
        raise ValueError(f"FAT12 root filename must not contain path separators: {filename!r}")
    if "." in upper:
        stem, ext = upper.rsplit(".", 1)
    else:
        stem, ext = upper, ""
    valid_re = re.compile(r"^[A-Z0-9!#$%&'()\-@^_`{}~]+$")
    if not stem or len(stem) > 8 or len(ext) > 3:
        raise ValueError(f"Filename does not fit FAT12 8.3 format: {filename!r}")
    if not valid_re.match(stem) or (ext and not valid_re.match(ext)):
        raise ValueError(f"Invalid FAT12 8.3 characters in filename: {filename!r}")
    return stem.ljust(8).encode("ascii") + ext.ljust(3).encode("ascii")


def _fat12_set(fat: bytearray, cluster: int, value: int) -> None:
    offset = (cluster * 3) // 2
    value &= 0x0FFF
    if cluster % 2 == 0:
        fat[offset] = value & 0xFF
        fat[offset + 1] = (fat[offset + 1] & 0xF0) | ((value >> 8) & 0x0F)
    else:
        fat[offset] = (fat[offset] & 0x0F) | ((value << 4) & 0xF0)
        fat[offset + 1] = (value >> 4) & 0xFF


def _fat12_get(fat: bytes, cluster: int) -> int:
    offset = (cluster * 3) // 2
    if cluster % 2 == 0:
        return fat[offset] | ((fat[offset + 1] & 0x0F) << 8)
    return ((fat[offset] & 0xF0) >> 4) | (fat[offset + 1] << 4)


def _dos_datetime(dt: Optional[datetime.datetime] = None) -> Tuple[int, int]:
    now = dt or datetime.datetime(2026, 1, 1, 12, 0, 0)
    year = max(1980, min(2107, now.year))
    dos_date = ((year - 1980) << 9) | (now.month << 5) | now.day
    dos_time = (now.hour << 11) | (now.minute << 5) | (now.second // 2)
    return dos_time, dos_date


def build_fat12_floppy_bytes(
    files: Dict[str, bytes],
    volume_label: str = "VAG_XP_AUTO",
    volume_serial: int = 0x56414731,
) -> bytes:
    """Create a spec-compliant 1.44 MB (1,474,560-byte) FAT12 floppy image in memory."""
    if len(files) > FAT12_ROOT_ENTRIES - 1:
        raise ValueError(f"Too many root files for 1.44 MB FAT12 floppy: {len(files)}")

    img = bytearray(FAT12_IMAGE_SIZE)

    vol_lbl = re.sub(r"[^A-Z0-9_ -]", "", volume_label.upper())[:11].ljust(11).encode("ascii")
    img[0:3] = b"\xeb\x3c\x90"
    img[3:11] = b"MSDOS5.0"
    struct.pack_into(
        "<HBHBHHBHHHII",
        img,
        11,
        FAT12_SECTOR_SIZE,
        1,
        1,
        FAT12_NUM_FATS,
        FAT12_ROOT_ENTRIES,
        FAT12_TOTAL_SECTORS,
        0xF0,
        FAT12_SECTORS_PER_FAT,
        18,
        2,
        0,
        0,
    )
    struct.pack_into(
        "<BBBI11s8s",
        img,
        36,
        0x00,
        0x00,
        0x29,
        volume_serial & 0xFFFFFFFF,
        vol_lbl,
        b"FAT12   ",
    )
    img[510:512] = b"\x55\xaa"

    fat = bytearray(FAT12_SECTORS_PER_FAT * FAT12_SECTOR_SIZE)
    fat[0] = 0xF0
    fat[1] = 0xFF
    fat[2] = 0xFF

    dos_time, dos_date = _dos_datetime()
    root_offset = FAT12_ROOT_START_SECTOR * FAT12_SECTOR_SIZE

    struct.pack_into(
        "<11sBBBHHHHHHHL",
        img,
        root_offset,
        vol_lbl,
        0x08,
        0,
        0,
        dos_time,
        dos_date,
        dos_date,
        0,
        dos_time,
        dos_date,
        0,
        0,
    )

    next_cluster = 2
    dir_slot = 1

    for fname, content in files.items():
        name83 = _encode_83_name(fname)
        size = len(content)
        clusters_needed = (size + FAT12_SECTOR_SIZE - 1) // FAT12_SECTOR_SIZE if size > 0 else 0
        if next_cluster - 2 + clusters_needed > FAT12_MAX_DATA_CLUSTERS:
            raise ValueError(f"1.44 MB FAT12 floppy capacity exceeded while adding {fname!r}")

        first_cluster = next_cluster if clusters_needed > 0 else 0
        for i in range(clusters_needed):
            cluster = next_cluster + i
            chunk = content[i * FAT12_SECTOR_SIZE : (i + 1) * FAT12_SECTOR_SIZE]
            sector = FAT12_DATA_START_SECTOR + (cluster - 2)
            data_pos = sector * FAT12_SECTOR_SIZE
            img[data_pos : data_pos + len(chunk)] = chunk
            next_val = (cluster + 1) if (i + 1 < clusters_needed) else 0xFFF
            _fat12_set(fat, cluster, next_val)
        next_cluster += clusters_needed

        entry_pos = root_offset + dir_slot * 32
        struct.pack_into(
            "<11sBBBHHHHHHHL",
            img,
            entry_pos,
            name83,
            0x20,
            0,
            0,
            dos_time,
            dos_date,
            dos_date,
            0,
            dos_time,
            dos_date,
            first_cluster,
            size,
        )
        dir_slot += 1

    fat1_pos = FAT12_SECTOR_SIZE
    fat2_pos = (1 + FAT12_SECTORS_PER_FAT) * FAT12_SECTOR_SIZE
    img[fat1_pos : fat1_pos + len(fat)] = fat
    img[fat2_pos : fat2_pos + len(fat)] = fat

    return bytes(img)


def read_fat12_floppy_files(image_bytes: bytes) -> Dict[str, bytes]:
    """Parse a 1.44 MB FAT12 floppy image back into {FILENAME.EXT: bytes} (for verification)."""
    if len(image_bytes) != FAT12_IMAGE_SIZE:
        raise ValueError(f"Expected {FAT12_IMAGE_SIZE} bytes, got {len(image_bytes)}")
    if image_bytes[510:512] != b"\x55\xaa":
        raise ValueError("Missing 0x55AA boot signature")
    bps, spc, rsvd, nfats, root_cnt, tot16, media, spf = struct.unpack_from("<HBHBHHBH", image_bytes, 11)
    if (bps, spc, rsvd, nfats, root_cnt, tot16, media, spf) != (512, 1, 1, 2, 224, 2880, 0xF0, 9):
        raise ValueError("Unexpected FAT12 BPB parameters")

    fat1 = image_bytes[bps : bps + spf * bps]
    fat2 = image_bytes[bps + spf * bps : bps + 2 * spf * bps]
    if fat1 != fat2:
        raise ValueError("FAT1 and FAT2 mismatch")

    root_pos = (rsvd + nfats * spf) * bps
    data_start = rsvd + nfats * spf + (root_cnt * 32) // bps
    result: Dict[str, bytes] = {}

    for i in range(root_cnt):
        entry = image_bytes[root_pos + i * 32 : root_pos + (i + 1) * 32]
        if entry[0] == 0x00:
            break
        if entry[0] == 0xE5:
            continue
        attr = entry[11]
        if attr & 0x08:
            continue
        stem = entry[0:8].decode("ascii").rstrip(" ")
        ext = entry[8:11].decode("ascii").rstrip(" ")
        fname = f"{stem}.{ext}" if ext else stem
        first_cluster, size = struct.unpack_from("<HL", entry, 26)
        data = bytearray()
        cluster = first_cluster
        seen = set()
        while 2 <= cluster < 0xFF8:
            if cluster in seen:
                raise ValueError(f"FAT12 cluster loop detected on {fname}")
            seen.add(cluster)
            sec = data_start + (cluster - 2)
            data.extend(image_bytes[sec * bps : (sec + 1) * bps])
            cluster = _fat12_get(fat1, cluster)
        result[fname] = bytes(data[:size])

    return result


# --- Runtime Tool Discovery & Port Allocation (matching VIMNetworkDefaults.m) ---

def _app_bundles() -> List[Path]:
    # build-windows-app.py and build-win-appkit.py stage their bundles separately.
    build = REPO_ROOT / "Source" / "Build"
    return [
        root / "ChimeraVM.app"
        for root in (
            build / "Products",
            build / "WinAppKit",
            build / "App",
            build / "App/Build/Products/Debug",
            build / "App/Build/Products/Release",
            Path("/Applications"),
        )
    ]


def find_app_binary(override: Optional[Path] = None) -> Path:
    if override:
        p = override.expanduser().resolve()
        if p.is_file():
            return p
        # Accept an explicitly selected upstream bundle as well as renamed bundles.
        for name in ("ChimeraVM", "Virtual Aero Glass"):
            binary = p / "Contents/MacOS" / name
            if binary.is_file():
                return binary
        raise FileNotFoundError(f"App bundle or executable not found at {p}")
    for app in _app_bundles():
        binary = app / "Contents/MacOS/ChimeraVM"
        if binary.is_file():
            return binary
    raise FileNotFoundError("Could not locate ChimeraVM.app. Pass --app.")


def build_launch_command(
    app_binary: Path,
    vm_bundle: Path,
    *,
    foreground: bool = False,
    diag_dir: Optional[Path] = None,
) -> List[str]:
    """Build ChimeraVM launch argv; defaults to --background so automation never steals focus."""
    cmd = [str(app_binary), "--open-vm", str(vm_bundle.resolve()), "--development-no-power-confirmation"]
    if not foreground:
        cmd.append("--background")
    if diag_dir is not None:
        cmd.extend(["--guest-diagnostics", str(diag_dir.expanduser().resolve())])
    return cmd


def find_qemu_img(override: Optional[Path] = None) -> Path:
    if override:
        p = override.expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"qemu-img not found at {p}")
        return p
    build = REPO_ROOT / "Source" / "Build"
    candidates = [
        build / "QEMU-arm64/qemu-img",
        build / "qemu-win-appkit/qemu-img",
        *(app / "Contents/Resources/Runtime/bin/qemu-img" for app in _app_bundles()),
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    which = shutil.which("qemu-img")
    if which:
        return Path(which)
    raise FileNotFoundError(
        "Could not locate qemu-img in Source/Build, ChimeraVM.app or PATH. Pass --qemu-img."
    )


def find_default_guest_tools() -> Optional[Path]:
    iso_name = "VirtualAeroGlassTools.iso"
    candidates = [REPO_ROOT / "Source/Build/Win7-Drivers" / iso_name]
    for app in _app_bundles():
        resources = app / "Contents/Resources"
        candidates.extend([resources / "Runtime" / iso_name, resources / iso_name])
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _port_available(port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def allocate_forward_ports(machines_dir: Path, exclude_bundle: Optional[Path] = None) -> Tuple[int, int]:
    """Allocate non-conflicting (SSHPort, FileSharingPort) matching VIMNetworkDefaults.m."""
    reserved = set()
    excl = exclude_bundle.resolve() if exclude_bundle else None
    if machines_dir.is_dir():
        for entry in machines_dir.iterdir():
            if entry.suffix != ".vintelmac" or not entry.is_dir():
                continue
            if excl and entry.resolve() == excl:
                continue
            plist_path = entry / "Machine.plist"
            if not plist_path.is_file():
                continue
            try:
                cfg = plistlib.loads(plist_path.read_bytes())
                for key in ("SSHPort", "FileSharingPort"):
                    val = cfg.get(key)
                    if isinstance(val, int):
                        reserved.add(val)
            except (OSError, plistlib.InvalidFileException, ValueError):
                continue

    def pick(start: int) -> int:
        for port in range(start, start + 256):
            if port in reserved or not _port_available(port):
                continue
            reserved.add(port)
            return port
        raise RuntimeError(f"No available localhost port in range {start}..{start + 255}")

    return pick(2222), pick(1445)


def _write_crlf_ascii(dest: Path, text: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    normalized = text.replace("\r\n", "\n").replace("\n", "\r\n")
    dest.write_bytes(normalized.encode("ascii"))


def _copy_tree_writable(src: Path, dst: Path) -> None:
    """Copy a directory tree (even from a read-only ISO mount) with owner-writable modes."""
    shutil.copytree(src, dst, copy_function=shutil.copy)
    for root, dirs, files in os.walk(dst):
        os.chmod(root, 0o755)
        for dname in dirs:
            os.chmod(os.path.join(root, dname), 0o755)
        for fname in files:
            os.chmod(os.path.join(root, fname), 0o644)


# --- Microsoft Update Catalog & Persistent Local Cache (Aligned with VIMWindowsUpdateCatalog.m) ---


class UpdateIntegrityError(RuntimeError):
    """Raised when catalog validation, HTTPS host policy, size, or SHA-256 verification fails."""


class UpdateSecurityError(UpdateIntegrityError):
    """Raised on non-retryable security policy violations (e.g., off-Microsoft redirects)."""


class UpdateNetworkError(RuntimeError):
    """Raised when downloading an official Microsoft update fails due to network/HTTP unavailability."""


DEFAULT_UPDATE_MAX_ATTEMPTS = 3
DEFAULT_UPDATE_RETRY_DELAYS: Tuple[float, ...] = (1.0, 3.0)


def _is_valid_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value)


def _is_safe_path_token(value: Any, max_len: int) -> bool:
    if not isinstance(value, str) or not value or len(value) > max_len:
        return False
    if value in (".", "..") or "/" in value or "\\" in value or ".." in value:
        return False
    return True


def is_allowed_update_url(url: str) -> bool:
    """Return True iff url is HTTPS on *.download.windowsupdate.com or *.update.microsoft.com with no userinfo."""
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return False
    if parsed.scheme.lower() != "https":
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return False
    return any(host == suffix or host.endswith("." + suffix) for suffix in ALLOWED_UPDATE_HOSTS)


def _mark_excluded_from_time_machine(path: Path) -> None:
    """Best-effort macOS NSURLIsExcludedFromBackupKey xattr on UpdatesCache/ without spawning subprocesses."""
    if sys.platform != "darwin":
        return
    try:
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        libc.setxattr.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_uint32,
            ctypes.c_int,
        ]
        libc.setxattr.restype = ctypes.c_int
        payload = plistlib.dumps("com.apple.backupd", fmt=plistlib.FMT_BINARY)
        libc.setxattr(
            os.fsencode(path),
            b"com.apple.metadata:com_apple_backup_excludeItem",
            payload,
            len(payload),
            0,
            0,
        )
    except Exception:
        pass


def resolve_updates_cache_dir(override: Optional[Path] = None) -> Path:
    if override is not None:
        cache_dir = override.expanduser().resolve()
    else:
        env_dir = os.environ.get("VAG_WINDOWS_UPDATES_DIR", "").strip()
        if env_dir:
            cache_dir = Path(env_dir).expanduser().resolve()
        else:
            cache_dir = DEFAULT_UPDATES_CACHE
    cache_dir.mkdir(parents=True, exist_ok=True)
    _mark_excluded_from_time_machine(cache_dir)
    return cache_dir


def resolve_updates_catalog_path(override: Optional[Path] = None) -> Path:
    if override is not None:
        return override.expanduser().resolve()
    env_path = os.environ.get("VAG_WINDOWS_UPDATES_CATALOG_PATH", "").strip()
    if env_path:
        return Path(env_path).expanduser().resolve()
    return DEFAULT_UPDATES_CATALOG


def load_updates_catalog(catalog_path: Optional[Path] = None) -> Dict[str, Any]:
    path = resolve_updates_catalog_path(catalog_path)
    if not path.is_file():
        raise UpdateIntegrityError(f"Windows update catalog not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise UpdateIntegrityError(f"Invalid Windows update catalog JSON at {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        raise UpdateIntegrityError(f"Malformed Windows update catalog structure at {path}")
    for entry in data["entries"]:
        if not isinstance(entry, dict):
            raise UpdateIntegrityError(f"Malformed catalog entry in {path}")
        if entry.get("enabled"):
            kb = entry.get("kb")
            arch = str(entry.get("arch") or "").lower()
            filename = entry.get("filename")
            iso_filename = entry.get("isoFilename")
            min_b = entry.get("minBuild")
            max_b = entry.get("maxBuild")
            order = entry.get("order")
            nbytes = entry.get("bytes")
            sha256 = entry.get("sha256")
            url = str(entry.get("url") or "")
            if (
                not _is_safe_path_token(kb, 32)
                or arch not in VALID_ARCHES
                or not _is_safe_path_token(filename, 200)
                or not _is_safe_path_token(iso_filename, 60)
                or not isinstance(min_b, int)
                or not isinstance(max_b, int)
                or min_b <= 0
                or max_b < min_b
                or not isinstance(order, int)
                or order <= 0
                or not isinstance(nbytes, int)
                or nbytes <= 0
                or not _is_valid_sha256_hex(sha256)
            ):
                raise UpdateIntegrityError(f"Invalid enabled catalog entry for {kb!r} ({arch!r}) in {path}")
            if not is_allowed_update_url(url):
                raise UpdateIntegrityError(f"Disallowed catalog URL for {kb!r}: {url!r}")
    return data


def matching_updates_for_guest(
    guest: str,
    arch: str,
    build: int,
    catalog_path: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    catalog = load_updates_catalog(catalog_path)
    norm_guest = guest.strip().lower()
    norm_arch = arch.strip().lower()
    matched: List[Dict[str, Any]] = []
    for entry in catalog["entries"]:
        if not entry.get("enabled"):
            continue
        if str(entry.get("guest", "")).lower() != norm_guest:
            continue
        if str(entry.get("arch", "")).lower() != norm_arch:
            continue
        if build < int(entry["minBuild"]) or build > int(entry["maxBuild"]):
            continue
        matched.append(dict(entry))
    matched.sort(key=lambda e: (int(e["order"]), str(e["kb"])))
    return matched


def cached_update_path(entry: Dict[str, Any], cache_dir: Path) -> Path:
    return cache_dir / str(entry["kb"]) / str(entry["arch"]).lower() / str(entry["filename"])


def sha256_file(path: Path, expected_bytes: Optional[int] = None) -> str:
    st = os.lstat(path)
    if not os.path.isfile(path) or os.path.islink(path):
        raise UpdateIntegrityError(f"Update file is not a regular file: {path}")
    if expected_bytes is not None and expected_bytes > 0 and st.st_size != expected_bytes:
        raise UpdateIntegrityError(f"Size mismatch for {path.name}: {st.st_size} != {expected_bytes}")
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        while True:
            chunk = fp.read(262144)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def verify_cached_update(entry: Dict[str, Any], cache_dir: Path) -> Optional[Path]:
    dst = cached_update_path(entry, cache_dir)
    if not dst.is_file() or dst.is_symlink():
        return None
    try:
        digest = sha256_file(dst, expected_bytes=int(entry["bytes"]))
    except (OSError, UpdateIntegrityError):
        return None
    if digest != str(entry["sha256"]).lower():
        return None
    return dst


def _acquire_cache_lock(cache_dir: Path) -> int:
    cache_dir.mkdir(parents=True, exist_ok=True)
    _mark_excluded_from_time_machine(cache_dir)
    lock_path = cache_dir / ".cache.lock"
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o644)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def _release_cache_lock(fd: int) -> None:
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _atomic_store_verified_seed(src: Path, entry: Dict[str, Any], cache_dir: Path) -> Path:
    dst = cached_update_path(entry, cache_dir)
    dst.parent.mkdir(parents=True, exist_ok=True)
    part = dst.parent / f"{entry['filename']}.{os.getpid()}.{uuid.uuid4().hex}.part"
    expected_bytes = int(entry["bytes"])
    expected_sha = str(entry["sha256"]).lower()
    h = hashlib.sha256()
    copied = 0
    try:
        with open(src, "rb") as fin, open(part, "wb") as fout:
            while True:
                chunk = fin.read(262144)
                if not chunk:
                    break
                copied += len(chunk)
                if copied > expected_bytes:
                    raise UpdateIntegrityError(f"Seed file exceeded expected size: {src}")
                fout.write(chunk)
                h.update(chunk)
            fout.flush()
            os.fsync(fout.fileno())
        if copied != expected_bytes or h.hexdigest().lower() != expected_sha:
            raise UpdateIntegrityError(f"Seed file verification failed: {src}")
        os.chmod(part, 0o644)
        os.replace(part, dst)
        return dst
    except Exception:
        part.unlink(missing_ok=True)
        raise


def import_updates_from_seed_dir(
    seed_dir: Path,
    entries: Sequence[Dict[str, Any]],
    cache_dir: Path,
) -> int:
    """Import verified .msu files matching locked bytes+SHA-256 from an explicit read-only seed directory."""
    if not seed_dir.is_dir() or not entries:
        return 0
    wanted_by_size: Dict[int, List[Dict[str, Any]]] = {}
    for e in entries:
        if verify_cached_update(e, cache_dir) is None:
            wanted_by_size.setdefault(int(e["bytes"]), []).append(e)
    if not wanted_by_size:
        return 0

    imported = 0
    lock_fd = _acquire_cache_lock(cache_dir)
    try:
        for cand in sorted(seed_dir.rglob("*.msu")):
            if not cand.is_file() or cand.is_symlink():
                continue
            try:
                sz = cand.stat().st_size
            except OSError:
                continue
            matches = wanted_by_size.get(sz)
            if not matches:
                continue
            try:
                digest = sha256_file(cand, expected_bytes=sz)
            except (OSError, UpdateIntegrityError):
                continue
            for entry in list(matches):
                if digest == str(entry["sha256"]).lower():
                    if verify_cached_update(entry, cache_dir) is None:
                        _atomic_store_verified_seed(cand, entry, cache_dir)
                        imported += 1
                    matches.remove(entry)
                    break
    finally:
        _release_cache_lock(lock_fd)
    return imported


def extract_download_url_from_catalog_dialog_html(
    html: str,
    preferred_filename: Optional[str] = None,
) -> Optional[str]:
    normalized = html.replace("\\/", "/")
    first_allowed: Optional[str] = None
    want_lower = preferred_filename.lower() if preferred_filename else ""
    for match in re.finditer(r"https?://[^\s'\"<>\\]+\.msu", normalized, re.IGNORECASE):
        cand = match.group(0)
        if is_allowed_update_url(cand):
            if first_allowed is None:
                first_allowed = cand
            if want_lower:
                parsed_path = urllib.parse.urlparse(cand).path
                if Path(parsed_path).name.lower() == want_lower:
                    return cand
    return first_allowed


class _StrictMicrosoftRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        if not is_allowed_update_url(resolved):
            raise UpdateSecurityError(f"Blocked redirect to disallowed host: {resolved!r}")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _is_non_retryable_http_status(status: int) -> bool:
    # 404/410 trigger DownloadDialog fallback; 408/416/429 are transient/recoverable and retryable.
    return 400 <= status < 500 and status not in (404, 408, 410, 416, 429)


def _format_update_speed(bytes_per_sec: float) -> str:
    if bytes_per_sec < 1024.0:
        return ""
    if bytes_per_sec >= 1_000_000.0:
        return f"{bytes_per_sec / 1_000_000.0:.1f} MB/s"
    return f"{bytes_per_sec / 1000.0:.0f} KB/s"


def _parse_content_range(header: Optional[str]) -> Optional[Tuple[int, int, int]]:
    if not header:
        return None
    m = re.match(r"^\s*bytes\s+(\d+)-(\d+)/(\d+)\s*$", header, re.IGNORECASE)
    if not m:
        return None
    start, end, total = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if start < 0 or end < start or total <= end:
        return None
    return start, end, total


def _partial_update_path(entry: Dict[str, Any], cache_dir: Path) -> Path:
    dst = cached_update_path(entry, cache_dir)
    return dst.parent / f"{entry['filename']}.partial"


def _acquire_entry_download_lock(entry: Dict[str, Any], cache_dir: Path) -> int:
    cache_dir.mkdir(parents=True, exist_ok=True)
    lock_path = cache_dir / f".dl-{entry['kb']}-{entry['arch']}.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def _lookup_catalog_dialog_url(
    update_id: str,
    dialog_url: str,
    *,
    preferred_filename: Optional[str] = None,
    timeout: float = 30.0,
    retry_delays: Sequence[float] = DEFAULT_UPDATE_RETRY_DELAYS,
) -> Optional[str]:
    if not update_id or not is_allowed_update_url(dialog_url):
        return None
    payload = json.dumps([{"size": 0, "languages": "", "uidInfo": update_id, "updateID": update_id}])
    body = urllib.parse.urlencode({"updateIDs": payload}).encode("utf-8")
    opener = urllib.request.build_opener(_StrictMicrosoftRedirectHandler())
    for attempt in range(1, 3):
        req = urllib.request.Request(
            dialog_url,
            data=body,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": "VirtualAeroGlass/1.0",
            },
            method="POST",
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                html = resp.read(512 * 1024).decode("utf-8", errors="replace")
            return extract_download_url_from_catalog_dialog_html(html, preferred_filename=preferred_filename)
        except UpdateSecurityError:
            raise
        except urllib.error.HTTPError as exc:
            code = int(exc.code)
            exc.close()
            if _is_non_retryable_http_status(code):
                return None
        except (urllib.error.URLError, http.client.HTTPException, OSError, TimeoutError):
            pass
        if attempt < 2 and retry_delays:
            time.sleep(max(0.0, float(retry_delays[0])))
    return None


def _download_single_url_to_cache(
    url: str,
    entry: Dict[str, Any],
    cache_dir: Path,
    timeout: float,
    *,
    on_progress: Optional[Callable[[int, float], None]] = None,
) -> Tuple[Optional[Path], int, int, int]:
    """Download or resume one update entry into `<filename>.partial` and atomically commit.

    Returns (cached_path_or_none, http_status, new_bytes_written, preserved_partial_offset).
    """
    if not is_allowed_update_url(url):
        raise UpdateSecurityError(f"Refusing download from disallowed URL: {url!r}")
    dst = cached_update_path(entry, cache_dir)
    dst.parent.mkdir(parents=True, exist_ok=True)
    part = _partial_update_path(entry, cache_dir)
    expected_bytes = int(entry["bytes"])
    expected_sha = str(entry["sha256"]).lower()
    opener = urllib.request.build_opener(_StrictMicrosoftRedirectHandler())

    entry_lock_fd = _acquire_entry_download_lock(entry, cache_dir)
    try:
        already = verify_cached_update(entry, cache_dir)
        if already is not None:
            if on_progress is not None:
                on_progress(expected_bytes, 0.0)
            return already, 200, 0, 0

        resume_offset = 0
        try:
            st = os.lstat(part)
            if not os.path.isfile(part) or os.path.islink(part) or st.st_size <= 0 or st.st_size > expected_bytes:
                part.unlink(missing_ok=True)
            elif st.st_size == expected_bytes:
                try:
                    existing_sha = sha256_file(part, expected_bytes=expected_bytes)
                except (OSError, UpdateIntegrityError):
                    existing_sha = ""
                if existing_sha == expected_sha:
                    os.chmod(part, 0o644)
                    lock_fd = _acquire_cache_lock(cache_dir)
                    try:
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        os.replace(part, dst)
                    finally:
                        _release_cache_lock(lock_fd)
                    if on_progress is not None:
                        on_progress(expected_bytes, 0.0)
                    return dst, 200, 0, 0
                part.unlink(missing_ok=True)
            else:
                resume_offset = int(st.st_size)
        except FileNotFoundError:
            pass

        headers = {"User-Agent": "VirtualAeroGlass/1.0", "Accept-Encoding": "identity"}
        if resume_offset > 0:
            headers["Range"] = f"bytes={resume_offset}-"
        req = urllib.request.Request(url, headers=headers)

        received = resume_offset
        new_bytes = 0
        resumed = False
        should_discard_partial = False
        try:
            with opener.open(req, timeout=timeout) as resp:
                final_url = resp.geturl()
                if not is_allowed_update_url(final_url):
                    should_discard_partial = (resume_offset == 0)
                    raise UpdateSecurityError(f"Final redirected URL failed Microsoft HTTPS whitelist: {final_url!r}")
                status_code = int(getattr(resp, "status", 200) or 200)
                cl_hdr = resp.headers.get("Content-Length")

                if status_code == 206 and resume_offset > 0:
                    cr = _parse_content_range(resp.headers.get("Content-Range"))
                    if (
                        cr is None
                        or cr[0] != resume_offset
                        or cr[1] != expected_bytes - 1
                        or cr[2] != expected_bytes
                    ):
                        should_discard_partial = True
                        raise UpdateIntegrityError(
                            f"Unexpected Content-Range for {entry['kb']}: {resp.headers.get('Content-Range')!r}"
                        )
                    if cl_hdr and cl_hdr.isdigit() and int(cl_hdr) != (expected_bytes - resume_offset):
                        should_discard_partial = True
                        raise UpdateIntegrityError(
                            f"Unexpected partial Content-Length for {entry['kb']}: {cl_hdr} != {expected_bytes - resume_offset}"
                        )
                    resumed = True
                    received = resume_offset
                elif status_code == 200:
                    if cl_hdr and cl_hdr.isdigit() and int(cl_hdr) != expected_bytes:
                        should_discard_partial = True
                        raise UpdateIntegrityError(
                            f"Unexpected Content-Length for {entry['kb']}: {cl_hdr} != {expected_bytes}"
                        )
                    resumed = False
                    received = 0
                else:
                    if status_code == 416:
                        should_discard_partial = True
                    return None, status_code, 0, (0 if should_discard_partial else resume_offset)

                h = hashlib.sha256()
                win_start = time.monotonic()
                win_bytes = 0
                cur_bps = 0.0
                last_emit = 0.0
                if on_progress is not None:
                    on_progress(received, 0.0)

                open_flags = (
                    (os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
                    if resumed
                    else (os.O_CREAT | os.O_TRUNC | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                )
                fd = os.open(str(part), open_flags, 0o644)
                try:
                    if resumed:
                        os.ftruncate(fd, resume_offset)
                        os.lseek(fd, resume_offset, os.SEEK_SET)
                    with os.fdopen(fd, "r+b" if resumed else "wb", closefd=True) as fout:
                        fd = -1
                        if resumed:
                            fout.seek(resume_offset)
                        while True:
                            chunk = resp.read(65536)
                            if not chunk:
                                break
                            received += len(chunk)
                            new_bytes += len(chunk)
                            if received > expected_bytes:
                                should_discard_partial = True
                                raise UpdateIntegrityError(
                                    f"Download for {entry['kb']} exceeded expected locked size ({expected_bytes} B)"
                                )
                            fout.write(chunk)
                            if not resumed:
                                h.update(chunk)
                            now = time.monotonic()
                            win_bytes += len(chunk)
                            dt = now - win_start
                            if dt >= 0.35:
                                inst = win_bytes / dt
                                cur_bps = (0.65 * inst + 0.35 * cur_bps) if cur_bps > 0.0 else inst
                                if dt >= 1.5:
                                    win_start = now
                                    win_bytes = 0
                            if on_progress is not None and (now - last_emit >= 1.5 or received >= expected_bytes):
                                last_emit = now
                                on_progress(received, cur_bps)
                        fout.flush()
                        os.fsync(fout.fileno())
                finally:
                    if fd >= 0:
                        os.close(fd)

                if received != expected_bytes:
                    raise UpdateIntegrityError(
                        f"Truncated download for {entry['kb']}: got {received} of {expected_bytes} bytes"
                    )
                if resumed:
                    actual_sha = sha256_file(part, expected_bytes=expected_bytes)
                else:
                    actual_sha = h.hexdigest().lower()
                if actual_sha != expected_sha:
                    should_discard_partial = True
                    raise UpdateIntegrityError(
                        f"SHA-256 verification failed for {entry['kb']}: got {actual_sha}, expected {expected_sha}"
                    )
                os.chmod(part, 0o644)
                lock_fd = _acquire_cache_lock(cache_dir)
                try:
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(part, dst)
                finally:
                    _release_cache_lock(lock_fd)
                return dst, status_code, new_bytes, 0
        except urllib.error.HTTPError as exc:
            code = int(exc.code)
            exc.close()
            if code == 416 or should_discard_partial or received <= 0:
                part.unlink(missing_ok=True)
                return None, code, new_bytes, 0
            return None, code, new_bytes, received
        except UpdateSecurityError:
            if should_discard_partial or received <= 0:
                part.unlink(missing_ok=True)
            raise
        except UpdateIntegrityError as exc:
            if should_discard_partial or received <= 0:
                part.unlink(missing_ok=True)
                exc.partial_offset = 0  # type: ignore[attr-defined]
            else:
                exc.partial_offset = received  # type: ignore[attr-defined]
            exc.new_bytes = new_bytes  # type: ignore[attr-defined]
            raise
        except (urllib.error.URLError, http.client.HTTPException, OSError, TimeoutError) as exc:
            if should_discard_partial or received <= 0:
                part.unlink(missing_ok=True)
                preserved = 0
            else:
                preserved = received
            net_exc = UpdateNetworkError(f"Network error downloading {entry['kb']}: {exc}")
            net_exc.partial_offset = preserved  # type: ignore[attr-defined]
            net_exc.new_bytes = new_bytes  # type: ignore[attr-defined]
            raise net_exc from exc
        except Exception:
            if should_discard_partial or received <= 0:
                part.unlink(missing_ok=True)
            raise
    finally:
        _release_cache_lock(entry_lock_fd)


def _download_entry_with_retries(
    *,
    url: str,
    entry: Dict[str, Any],
    entry_index: int,
    total_count: int,
    base_offset: int,
    total_bytes: int,
    is_fallback_pass: bool,
    cache_dir: Path,
    timeout: float,
    max_attempts: int,
    retry_delays: Sequence[float],
    emit_progress: Callable[[str], None],
) -> Tuple[Optional[Path], int, Optional[Exception], int]:
    """Download one entry with HTTP Range resume and bounded backoff retries.

    Returns (cached_path_or_none, last_http_status, last_error, retries_used).
    Raises UpdateSecurityError immediately without retry.
    """
    max_consecutive = max(1, int(max_attempts))
    max_total = max(max_consecutive, 8)
    progress_threshold = 64 * 1024
    last_status = 0
    last_exc: Optional[Exception] = None
    retries_used = 0
    consecutive_failures = 0
    total_attempts = 0

    guest_key = str(entry.get("guest") or "").strip().lower()
    guest_label = {"vista": "Windows Vista", "win7": "Windows 7"}.get(guest_key, "Windows")

    def _on_bytes(recvd: int, bps: float) -> None:
        agg = min(base_offset + recvd, total_bytes)
        speed = _format_update_speed(bps)
        if total_bytes >= 1_000_000:
            pair = f"{agg / 1_000_000.0:.1f} / {total_bytes / 1_000_000.0:.1f} MB"
        else:
            pair = f"{agg / 1000.0:.1f} / {total_bytes / 1000.0:.1f} KB"
        if speed:
            emit_progress(f"Downloading {guest_label} updates ({entry_index}/{total_count} · {pair} · {speed})…")
        else:
            emit_progress(f"Downloading {guest_label} updates ({entry_index}/{total_count} · {pair})…")

    while total_attempts < max_total:
        total_attempts += 1
        new_bytes = 0
        partial_offset = 0
        try:
            path_out, status, new_bytes, partial_offset = _download_single_url_to_cache(
                url, entry, cache_dir, timeout, on_progress=_on_bytes
            )
            last_status = status
            if path_out is not None:
                return path_out, status, None, retries_used
            last_exc = UpdateNetworkError(
                f"Microsoft Update Catalog returned HTTP {status} for {entry['kb']} ({entry['arch']})"
            )
            if _is_non_retryable_http_status(status):
                return None, status, last_exc, retries_used
            if not is_fallback_pass and status in (404, 410):
                return None, status, last_exc, retries_used
        except UpdateSecurityError:
            raise
        except (UpdateNetworkError, UpdateIntegrityError) as exc:
            last_exc = exc
            last_status = 0
            new_bytes = int(getattr(exc, "new_bytes", 0) or 0)
            partial_offset = int(getattr(exc, "partial_offset", 0) or 0)

        if new_bytes >= progress_threshold and partial_offset > 0:
            consecutive_failures = 0
        else:
            consecutive_failures += 1

        if consecutive_failures < max_consecutive and total_attempts < max_total:
            retries_used += 1
            if partial_offset > 0:
                emit_progress(f"Connection interrupted — resuming update {entry_index} of {total_count}…")
            else:
                emit_progress(f"Connection interrupted — retrying update {entry_index} of {total_count}…")
            if retry_delays:
                step = max(0, consecutive_failures - 1)
                delay_idx = min(step, len(retry_delays) - 1)
                delay = max(0.0, float(retry_delays[delay_idx]))
                if delay > 0:
                    time.sleep(delay)
        else:
            break

    return None, last_status, last_exc, retries_used


def ensure_updates_staged(
    *,
    guest: str,
    arch: str,
    build: int,
    mode: str = "auto",
    cache_dir: Optional[Path] = None,
    seed_dir: Optional[Path] = None,
    catalog_path: Optional[Path] = None,
    timeout: float = 60.0,
    max_attempts: int = DEFAULT_UPDATE_MAX_ATTEMPTS,
    retry_delays: Sequence[float] = DEFAULT_UPDATE_RETRY_DELAYS,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Resolve, verify, and (if allowed) download official Microsoft updates for (guest, arch, build)."""
    if mode not in VALID_WINDOWS_UPDATES_MODES:
        raise ValueError(f"Unsupported --windows-updates mode: {mode!r}")
    if mode == "skip":
        return [], {"mode": "skip", "status": "skipped", "bundled_count": 0}

    catalog = load_updates_catalog(catalog_path)
    entries = matching_updates_for_guest(guest, arch, build, catalog_path=catalog_path)
    if not entries:
        return [], {"mode": mode, "status": "not-applicable", "bundled_count": 0}

    resolved_cache = resolve_updates_cache_dir(cache_dir)
    dialog_url = str(catalog.get("downloadDialogURL") or CATALOG_DOWNLOAD_DIALOG_URL)

    def _emit(msg: str) -> None:
        if progress_cb is not None:
            progress_cb(msg)
        else:
            print(msg, file=sys.stderr)

    # Check explicit read-only seed directory (--updates-seed-dir or VAG_WIN7_UPDATES_DIR).
    # NEVER silently scan ~/Downloads (macOS TCC policy).
    explicit_seed: Optional[Path] = None
    if seed_dir is not None:
        explicit_seed = seed_dir.expanduser().resolve()
    else:
        env_seed = os.environ.get("VAG_WIN7_UPDATES_DIR", "").strip()
        if env_seed:
            explicit_seed = Path(env_seed).expanduser().resolve()
    imported_from_seed = 0
    if explicit_seed is not None and explicit_seed.is_dir():
        imported_from_seed = import_updates_from_seed_dir(explicit_seed, entries, resolved_cache)

    staged: List[Dict[str, Any]] = []
    downloaded_kbs: List[str] = []
    missing_kbs: List[str] = []
    total_retries = 0
    fallback_used = False
    total_entries = len(entries)
    total_bytes = sum(int(e["bytes"]) for e in entries)
    completed_bytes = 0

    # Download missing entries with per-entry advisory locks and HTTP Range 206 resume on `.partial`;
    # _download_single_url_to_cache acquires global `.cache.lock` narrowly during atomic os.replace() commit,
    # preserving every completed file (and valid `.partial` prefix) across retries.
    for idx, entry in enumerate(entries, start=1):
        verified = verify_cached_update(entry, resolved_cache)
        if verified is None:
            if mode == "offline":
                missing_kbs.append(str(entry["kb"]))
                continue
            primary_url = str(entry["url"])
            path_out, status, last_exc, retries = _download_entry_with_retries(
                url=primary_url,
                entry=entry,
                entry_index=idx,
                total_count=total_entries,
                base_offset=completed_bytes,
                total_bytes=total_bytes,
                is_fallback_pass=False,
                cache_dir=resolved_cache,
                timeout=timeout,
                max_attempts=max_attempts,
                retry_delays=retry_delays,
                emit_progress=_emit,
            )
            total_retries += retries

            if (
                path_out is None
                and not _is_non_retryable_http_status(status)
                and str(entry.get("updateId") or "")
            ):
                _emit(f"Looking up alternate Microsoft link (update {idx} of {total_entries})…")
                fallback_url = _lookup_catalog_dialog_url(
                    str(entry.get("updateId") or ""),
                    dialog_url,
                    preferred_filename=str(entry.get("filename") or ""),
                    timeout=min(30.0, timeout),
                    retry_delays=retry_delays,
                )
                if fallback_url and fallback_url != primary_url:
                    fallback_used = True
                    path_out, status, fb_exc, fb_retries = _download_entry_with_retries(
                        url=fallback_url,
                        entry=entry,
                        entry_index=idx,
                        total_count=total_entries,
                        base_offset=completed_bytes,
                        total_bytes=total_bytes,
                        is_fallback_pass=True,
                        cache_dir=resolved_cache,
                        timeout=timeout,
                        max_attempts=max_attempts,
                        retry_delays=retry_delays,
                        emit_progress=_emit,
                    )
                    total_retries += fb_retries
                    if fb_exc is not None:
                        last_exc = fb_exc

            if path_out is None:
                saved_note = (
                    f" ({len(staged)} of {total_entries} updates saved in {resolved_cache}; re-run to resume)"
                    if staged
                    else ""
                )
                if isinstance(last_exc, UpdateIntegrityError):
                    raise UpdateIntegrityError(f"{last_exc}{saved_note}") from last_exc
                if isinstance(last_exc, UpdateNetworkError):
                    raise UpdateNetworkError(f"{last_exc}{saved_note}") from last_exc
                raise UpdateNetworkError(
                    f"Microsoft Update Catalog returned HTTP {status} for {entry['kb']} ({entry['arch']}){saved_note}"
                )
            verified = path_out
            downloaded_kbs.append(str(entry["kb"]))
        completed_bytes += int(entry["bytes"])
        staged.append(
            {
                "order": int(entry["order"]),
                "kb": str(entry["kb"]),
                "isoFilename": str(entry["isoFilename"]),
                "sha256": str(entry["sha256"]).lower(),
                "bytes": int(entry["bytes"]),
                "localPath": str(verified),
            }
        )

    if missing_kbs:
        raise UpdateNetworkError(
            f"Offline updates cache at {resolved_cache} is missing required updates: {', '.join(missing_kbs)}"
        )

    return staged, {
        "mode": mode,
        "status": "downloaded" if downloaded_kbs else "cached",
        "cache_dir": str(resolved_cache),
        "imported_from_seed": imported_from_seed,
        "downloaded_kbs": downloaded_kbs,
        "retried_attempts": total_retries,
        "fallback_used": fallback_used,
        "bundled_count": len(staged),
        "kbs": [u["kb"] for u in staged],
    }


def uses_winpe_servicing(guest: str, build: Union[int, str]) -> bool:
    """Return True when offline updates should be injected into WinPE <servicing>.

    Empirically proven 3/3 PASS on Windows 7 SP1 (7601); strictly False on Vista SP2 (6002),
    which stays on the proven post-boot pkgmgr.exe pipeline.
    """
    b = int(build) if isinstance(build, int) else (int(build) if str(build).isdigit() else 0)
    return guest.strip().lower() == "win7" and b == 7601


def _is_safe_servicing_cab_name(name: str) -> bool:
    if not name or len(name) > 60 or name in (".", "..") or ".." in name:
        return False
    low = name.lower()
    if not low.endswith(".cab") or "wsusscan" in low:
        return False
    return bool(re.match(r"^[A-Za-z0-9._-]+$", name))


def _is_safe_servicing_attr(val: str) -> bool:
    if not val or len(val) > 160:
        return False
    return all(0x21 <= ord(ch) <= 0x7E and ch not in '<>"\'&' for ch in val)


def extract_msu_servicing_package(
    msu_path: Path,
    dest_servicing_dir: Path,
) -> Optional[Tuple[str, Dict[str, str], int]]:
    """Extract inner .cab + Microsoft <assemblyIdentity> from an .msu using macOS inbox /usr/bin/bsdtar."""
    bsdtar = Path("/usr/bin/bsdtar")
    if not msu_path.is_file() or not bsdtar.is_file():
        return None
    with tempfile.TemporaryDirectory(prefix="vag-msu-ex-") as td:
        os.chmod(td, 0o700)
        res = subprocess.run(
            [str(bsdtar), "-xf", str(msu_path), "-C", td],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if res.returncode != 0:
            return None
        td_path = Path(td)
        cabs: List[Path] = []
        xmls: List[Path] = []
        for entry in sorted(td_path.iterdir()):
            if entry.is_symlink() or not entry.is_file():
                continue
            low = entry.name.lower()
            if low.endswith(".cab") and "wsusscan" not in low:
                cabs.append(entry)
            elif low.endswith(".xml"):
                xmls.append(entry)
        if len(cabs) != 1 or len(xmls) != 1:
            return None
        cab = cabs[0]
        if not _is_safe_servicing_cab_name(cab.name):
            return None
        try:
            root = ET.fromstring(xmls[0].read_bytes())
        except ET.ParseError:
            return None
        ai_raw: Optional[Dict[str, str]] = None
        for elem in root.iter():
            if elem.tag.endswith("assemblyIdentity"):
                ai_raw = dict(elem.attrib)
                break
        if not ai_raw:
            return None
        req_keys = ("name", "version", "language", "processorArchitecture", "publicKeyToken")
        identity: Dict[str, str] = {}
        for k in req_keys:
            v = str(ai_raw.get(k) or "")
            if not _is_safe_servicing_attr(v):
                return None
            identity[k] = v
        bt = str(ai_raw.get("buildType") or "")
        if bt:
            if not _is_safe_servicing_attr(bt):
                return None
            identity["buildType"] = bt
        dst_cab = dest_servicing_dir / cab.name
        if dst_cab.exists():
            return None
        shutil.copy2(cab, dst_cab)
        os.chmod(dst_cab, 0o644)
        cab_size = dst_cab.stat().st_size
        if cab_size <= 0:
            return None
        return cab.name, identity, cab_size


def inject_servicing_into_autounattend_xml(
    xml_bytes: bytes,
    servicing_packages: Sequence[Dict[str, Any]],
) -> Optional[bytes]:
    """Inject top-level <servicing> + windowsPE <UseConfigurationSet>true</UseConfigurationSet> into Autounattend.xml."""
    if not xml_bytes or not servicing_packages:
        return xml_bytes
    text = xml_bytes.decode("utf-8")
    if "<servicing>" in text or "<UseConfigurationSet>" in text:
        return xml_bytes
    winpe_idx = text.find('<settings pass="windowsPE">')
    ud_idx = text.find("<UserData>")
    if winpe_idx < 0 or ud_idx < 0:
        return None
    attr_order = ("name", "version", "language", "processorArchitecture", "publicKeyToken", "buildType")
    lines = ["  <servicing>"]
    for pkg in servicing_packages:
        cab_name = str(pkg.get("cabFilename") or "")
        ident = pkg.get("identity")
        if not _is_safe_servicing_cab_name(cab_name) or not isinstance(ident, dict):
            return None
        pairs = [f'{k}="{_xe(str(ident[k]))}"' for k in attr_order if ident.get(k)]
        if len(pairs) < 5:
            return None
        loc = f"%configsetroot%\\servicing\\{cab_name}"
        if len(loc) > 259:
            return None
        lines.append('    <package action="install">')
        lines.append(f"      <assemblyIdentity {' '.join(pairs)} />")
        lines.append(f'      <source location="{_xe(loc)}" />')
        lines.append("    </package>")
    lines.append("  </servicing>")
    servicing_block = "\r\n".join(lines) + "\r\n"

    # Insert from back to front so earlier indices stay valid.
    text = text[:ud_idx] + "<UseConfigurationSet>true</UseConfigurationSet>\r\n      " + text[ud_idx:]
    line_start = text.rfind("\n", 0, winpe_idx)
    insert_idx = (line_start + 1) if line_start >= 0 else winpe_idx
    text = text[:insert_idx] + servicing_block + text[insert_idx:]
    out = text.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
    assert not out.startswith(b"\xef\xbb\xbf"), "Autounattend.xml must NOT contain UTF-8 BOM"
    return out


def build_express_setup_iso(
    *,
    output_iso: Path,
    guest: str,
    arch: str,
    build: str,
    installer_kind: str = "wim",
    autounattend_bytes: Optional[bytes],
    guest_tools_mode: str,
    guest_tools_source: Optional[Path],
    with_harness: bool,
    harness_dir: Optional[Path],
    driver_dir: Optional[Path],
    compact_os: str,
    cleanup_dism: bool,
    auto_reboot: bool,
    username: str = "",
    password: str = "",
    staged_updates: Optional[Sequence[Dict[str, Any]]] = None,
    keep_auto_logon: bool = True,
    enable_aero: bool = False,
) -> Dict[str, Any]:
    """Build State/VAGExpressSetup.iso atomically with 0700 staging, 0600 mode, and backup exclusion."""
    with tempfile.TemporaryDirectory(prefix="vag-express-stage-") as td:
        os.chmod(td, 0o700)
        stage = Path(td) / "stage"
        stage.mkdir(mode=0o700, parents=True, exist_ok=True)
        express_dir = stage / "express"
        express_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

        tag_lines = [
            "Product=VirtualAeroGlassExpress",
            f"Guest={guest}",
            f"Arch={arch}",
            f"Build={build}",
            f"CreatedUTC={datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        ]
        _write_crlf_ascii(stage / "VAG_EXPRESS.TAG", "\n".join(tag_lines) + "\n")

        effective_autounattend = autounattend_bytes
        used_winpe_servicing = False
        servicing_packages: List[Dict[str, Any]] = []
        bundled_updates = 0

        if staged_updates:
            validated_items: List[Dict[str, Any]] = []
            for idx, item in enumerate(staged_updates, start=1):
                src_path = Path(str(item["localPath"]))
                iso_name = str(item["isoFilename"])
                if not _is_safe_path_token(iso_name, 60):
                    raise UpdateIntegrityError(
                        f"Update ISO filename {iso_name!r} is unsafe or exceeds Joliet 60-char safe limit"
                    )
                if not src_path.is_file():
                    raise FileNotFoundError(f"Staged update file not found: {src_path}")
                validated_items.append(
                    {
                        "order": int(item.get("order", idx)),
                        "kb": str(item.get("kb", "")),
                        "isoFilename": iso_name,
                        "sha256": str(item.get("sha256", "")).lower(),
                        "bytes": int(item.get("bytes", src_path.stat().st_size)),
                        "localPath": src_path,
                    }
                )
            validated_items.sort(key=lambda x: (x["order"], x["kb"]))

            updates_dir = stage / "updates"
            updates_dir.mkdir(parents=True, exist_ok=True)

            if uses_winpe_servicing(guest, build) and effective_autounattend is not None:
                servicing_dir = stage / "servicing"
                servicing_dir.mkdir(parents=True, exist_ok=True)
                extracted: List[Dict[str, Any]] = []
                all_ok = True
                for item in validated_items:
                    ex = extract_msu_servicing_package(item["localPath"], servicing_dir)
                    if ex is None:
                        all_ok = False
                        break
                    cab_name, ident, cab_bytes = ex
                    extracted.append(
                        {
                            "order": item["order"],
                            "kb": item["kb"],
                            "isoFilename": item["isoFilename"],
                            "cabFilename": cab_name,
                            "servicingPath": f"servicing/{cab_name}",
                            "packageName": ident["name"],
                            "identity": ident,
                            "sha256": item["sha256"],
                            "bytes": cab_bytes,
                        }
                    )
                if all_ok and len(extracted) == len(validated_items):
                    injected = inject_servicing_into_autounattend_xml(effective_autounattend, extracted)
                    if injected is not None:
                        effective_autounattend = injected
                        used_winpe_servicing = True
                        servicing_packages = extracted
                if not used_winpe_servicing:
                    shutil.rmtree(servicing_dir, ignore_errors=True)

            manifest_entries: List[Dict[str, Any]] = []
            if used_winpe_servicing:
                order_lines: List[str] = []
                for sp in servicing_packages:
                    manifest_entries.append(
                        {
                            "order": sp["order"],
                            "kb": sp["kb"],
                            "isoFilename": sp["isoFilename"],
                            "cabFilename": sp["cabFilename"],
                            "servicingPath": sp["servicingPath"],
                            "packageName": sp["packageName"],
                            "sha256": sp["sha256"],
                            "bytes": sp["bytes"],
                        }
                    )
                    order_lines.append(f"{sp['order']:02d}|{sp['kb']}|{sp['packageName']}|{sp['cabFilename']}")
                    bundled_updates += 1
                _write_crlf_ascii(updates_dir / "servicing-order.txt", "\n".join(order_lines) + "\n")
            else:
                for item in validated_items:
                    dst_file = updates_dir / item["isoFilename"]
                    shutil.copy2(item["localPath"], dst_file)
                    os.chmod(dst_file, 0o644)
                    manifest_entries.append(
                        {
                            "order": item["order"],
                            "kb": item["kb"],
                            "isoFilename": item["isoFilename"],
                            "sha256": item["sha256"],
                            "bytes": item["bytes"],
                        }
                    )
                    bundled_updates += 1

            manifest_obj = {
                "schemaVersion": 1,
                "guest": guest,
                "arch": arch,
                "build": int(build) if build.isdigit() else 0,
                "servicingMode": "winpe" if used_winpe_servicing else "online",
                "updates": manifest_entries,
            }
            (updates_dir / "manifest.json").write_text(
                json.dumps(manifest_obj, indent=2) + "\n", encoding="utf-8"
            )

        if effective_autounattend is not None:
            (stage / "Autounattend.xml").write_bytes(effective_autounattend)

        use_nt5_script = installer_kind == "xp" or (build.isdigit() and int(build) < BUILD_INBOX_AHCI)
        tpl_names = ("xp-post-install.cmd",) if use_nt5_script else ("stage-express.cmd", "post-install.cmd")
        for tpl_name in tpl_names:
            tpl_path = EXPRESS_TEMPLATES_DIR / tpl_name
            if not tpl_path.is_file():
                raise FileNotFoundError(f"Missing ExpressInstall template: {tpl_path}")
            _write_crlf_ascii(express_dir / tpl_name, tpl_path.read_text(encoding="ascii"))

        tools_flag = "skip" if guest_tools_mode == "skip" else ("nodriver" if guest_tools_mode == "nodriver" else "auto")
        has_updates = bool(staged_updates)
        cfg_lines = [
            "# Virtual Aero Glass Express Post-Install Configuration",
            f"VAG_GUEST={guest}",
            f"VAG_ARCH={arch}",
            f"VAG_BUILD={build}",
            f"VAG_GUEST_TOOLS={tools_flag}",
            f"VAG_WITH_HARNESS={'1' if with_harness else '0'}",
            "VAG_DEV_PROFILE=1",
            f"VAG_COMPACT_OS={compact_os}",
            f"VAG_CLEANUP_DISM={'1' if cleanup_dism else '0'}",
            f"VAG_AUTO_REBOOT={'1' if auto_reboot else '0'}",
            f"VAG_HAS_UPDATES={'1' if has_updates else '0'}",
            f"VAG_WINPE_SERVICING={'1' if used_winpe_servicing else '0'}",
            f"VAG_KEEP_AUTOLOGON={'1' if keep_auto_logon else '0'}",
            f"VAG_ENABLE_AERO={'1' if enable_aero else '0'}",
        ]
        if username:
            cfg_lines.append(f"VAG_USERNAME={sanitize_ascii_field(username, 'User')}")
        if use_nt5_script and password:
            cfg_lines.append(f"VAG_PASSWORD={sanitize_ascii_field(password, '')}")
        _write_crlf_ascii(express_dir / "express.cfg", "\n".join(cfg_lines) + "\n")

        bundled_tools = False
        if guest_tools_mode != "skip" and guest_tools_source is not None:
            tools_dest = stage / "tools"
            if guest_tools_source.is_dir():
                _copy_tree_writable(guest_tools_source, tools_dest)
                bundled_tools = True
            elif guest_tools_source.is_file() and guest_tools_source.suffix.lower() == ".iso":
                with iso_inspect.mount_iso_readonly(guest_tools_source) as mnt:
                    _copy_tree_writable(mnt.mount_point, tools_dest)
                bundled_tools = True

        bundled_drivers = False
        if driver_dir is not None:
            if not driver_dir.is_dir():
                raise FileNotFoundError(f"Driver directory not found: {driver_dir}")
            _copy_tree_writable(driver_dir, stage / "$WinPEDriver$")
            bundled_drivers = True

        bundled_harness = False
        if harness_dir is not None:
            if not harness_dir.is_dir():
                raise FileNotFoundError(f"Harness directory not found: {harness_dir}")
            _copy_tree_writable(harness_dir, stage / "harness")
            bundled_harness = True

        # P1-5 zero-TOCTOU: build ISO inside 0700 td, chmod 0600 BEFORE moving to output_iso.
        output_iso.parent.mkdir(parents=True, exist_ok=True)
        staged_iso = Path(td) / "express-setup.iso"
        try:
            subprocess.run(
                [
                    "hdiutil",
                    "makehybrid",
                    "-iso",
                    "-joliet",
                    "-default-volume-name",
                    "VAG_EXPRESS",
                    "-o",
                    str(staged_iso),
                    str(stage),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            os.chmod(staged_iso, 0o600)
            try:
                os.replace(staged_iso, output_iso)
                os.chmod(output_iso, 0o600)
                _exclude_from_backup(output_iso)
            except OSError:
                _write_protected_bytes(output_iso, staged_iso.read_bytes())
        except subprocess.CalledProcessError as exc:
            raise RuntimeError(
                f"hdiutil makehybrid failed ({exc.returncode}): {exc.stderr or exc.stdout}"
            ) from exc

    return {
        "path": str(output_iso),
        "size_bytes": output_iso.stat().st_size,
        "bundled_tools": bundled_tools,
        "bundled_drivers": bundled_drivers,
        "bundled_harness": bundled_harness,
        "bundled_updates": bundled_updates,
        "winpe_servicing": used_winpe_servicing,
        "servicing_packages": [sp["kb"] for sp in servicing_packages],
    }


def _default_vm_name_from_inspection(res: ISOInspectionResult) -> str:
    family_labels = {
        "win2k": "Windows 2000",
        "winxp": "Windows XP",
        "longhorn": "Windows Longhorn",
        "vista": "Windows Vista",
        "win7": "Windows 7",
        "win8": "Windows 8",
        "win81": "Windows 8.1",
        "win10": "Windows 10",
        "win11": "Windows 11",
        "windows": "Windows",
    }
    base = family_labels.get(res.guest, res.guest)
    parts = [base]
    if res.release_label and res.release_label != "RTM":
        clean_lbl = res.release_label.replace("/", "-").replace(":", "-")
        if not clean_lbl.lower().startswith(base.lower()):
            parts.append(clean_lbl)
        else:
            parts = [clean_lbl]
    if res.arch not in " ".join(parts).lower():
        parts.append(res.arch)
    return " ".join(parts)


def _resolve_target_image(res: ISOInspectionResult, edition_arg: str) -> Optional[WIMImageInfo]:
    if res.installer_kind != "wim":
        return None
    if edition_arg.lower() == "auto":
        return res.get_image(res.recommended_index)
    if edition_arg.isdigit():
        idx = int(edition_arg)
        img = res.get_image(idx)
        if img is None:
            valid = [str(i.index) for i in res.images]
            raise ValueError(f"Edition index {idx} not found in ISO (available: {', '.join(valid)})")
        return img
    want = re.sub(r"[\s_-]+", "", edition_arg.strip().lower())
    for img in res.images:
        if img.sku_id == want:
            return img
    for img in res.images:
        if want in img.display_name.lower() or want in img.name.lower():
            return img
    avail = [f"{i.index}:{i.sku_id}({i.display_name})" for i in res.images]
    raise ValueError(f"Edition {edition_arg!r} not found in ISO (available: {', '.join(avail)})")


def _qemu_img_info(qemu_img: Path, disk_path: Path) -> Dict[str, Any]:
    out = subprocess.check_output(
        [str(qemu_img), "info", "--output=json", str(disk_path)],
        stderr=subprocess.PIPE,
        text=True,
    )
    return json.loads(out)


def _create_machine_plist(
    *,
    identifier: str,
    profile: WindowsHardwareProfile,
    disk_gib: int,
    ssh_port: int,
    smb_port: int,
    optical_media: Optional[str],
    express_setup_iso: Optional[str],
    express_floppy: Optional[str],
    install_state: str,
) -> Dict[str, Any]:
    cfg: Dict[str, Any] = {
        "FormatVersion": 1,
        "Identifier": identifier,
        "Guest": profile.guest,
        "GuestArch": profile.arch,
        "GuestBuild": profile.build,
        "GuestVersion": profile.guest_version,
        "MachineChipset": profile.chipset,
        "StorageBus": profile.storage_bus,
        "NetworkAdapter": profile.network_adapter,
        "AudioDevice": profile.audio_device,
        "WindowsGPU": profile.windows_gpu,
        "WindowsVRAMMiB": profile.vram_mib,
        "SharedFolderBackend": profile.shared_folder_backend,
        "FirmwareSource": profile.firmware_source,
        "TPMEnabled": profile.tpm_enabled,
        "CPUCount": profile.cpu_count,
        "MemoryMiB": profile.memory_mib,
        "Disk": "Disks/System.qcow2",
        "DiskGiB": disk_gib,
        "InstallState": install_state,
        "DisplayMode": profile.display_mode,
        "RetinaEnabled": profile.retina_enabled,
        "AutoDisplayScalingEnabled": profile.auto_display_scaling,
        "DisplayScalingFilter": "auto",
        "DynamicResolutionEnabled": True,
        "DisplayRefreshRate": profile.display_refresh_rate,
        "NeptuneBackend": "dxmt",
        "WindowsKeyboardMapping": "default",
        "RelativeMouseRawInput": True,
        "ClipboardEnabled": True,
        "PassPowerStatus": True,
        "ModernHTTPSEnabled": profile.modern_https,
        "AudioEnabled": True,
        "NetworkConnected": True,
        "SSHEnabled": True,
        "SSHPort": ssh_port,
        "FileSharingEnabled": True,
        "FileSharingPort": smb_port,
        "AdditionalMedia": [],
        "OpticalMedia": optical_media or "",
    }
    if express_setup_iso:
        cfg["ExpressSetupISO"] = express_setup_iso
    if express_floppy:
        cfg["ExpressFloppy"] = express_floppy
    return cfg


def _publish_bundle_atomic(stage: Path, destination: Path, overwrite: bool) -> None:
    """Publish a fully built VM bundle safely; on --overwrite never destroy existing VM until stage is ready."""
    if not destination.exists():
        os.replace(stage, destination)
        return
    if not overwrite:
        raise FileExistsError(f"VM bundle already exists: {destination} (pass --overwrite to replace)")
    backup = destination.parent / f".{destination.name}.{os.getpid()}.old"
    if backup.exists():
        shutil.rmtree(backup)
    os.replace(destination, backup)
    try:
        os.replace(stage, destination)
    except Exception:
        # Roll back original VM bundle so user data is never lost on failure.
        if not destination.exists() and backup.exists():
            os.replace(backup, destination)
        raise
    shutil.rmtree(backup, ignore_errors=True)


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    tmp = target.parent / f".{target.name}.{os.getpid()}.tmp"
    try:
        tmp.write_bytes(data)
        os.replace(tmp, target)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def create_vm_from_args(
    args: argparse.Namespace,
    pre_inspected: Optional[ISOInspectionResult] = None,
) -> Dict[str, Any]:
    inspection: Optional[ISOInspectionResult] = None
    target_image: Optional[WIMImageInfo] = None
    advisories: List[str] = []
    support_tier = "supported"

    if args.iso is not None:
        inspection = (
            pre_inspected
            if pre_inspected is not None
            else iso_inspect.inspect_iso(args.iso, preferred_arch=getattr(args, "arch", None))
        )
        if not inspection.supported:
            raise RuntimeError(
                f"Blocked unsupported ISO ({inspection.unsupported_reason}): {inspection.unsupported_message}"
            )
        target_image = _resolve_target_image(inspection, args.edition)
        guest = target_image.guest if target_image else inspection.guest
        arch = target_image.arch if target_image else inspection.arch
        version_spec = (
            f"{target_image.major}.{target_image.minor}.{target_image.build}"
            if target_image
            else f"{inspection.nt_major}.{inspection.nt_minor}.{inspection.build}"
        )
        is_server = target_image.is_server if target_image else inspection.is_server
        support_tier = inspection.support_tier
        advisories.extend(inspection.advisories)
        vm_name = validate_vm_name(args.name or _default_vm_name_from_inspection(inspection))
    else:
        if not args.guest:
            raise ValueError(f"Provide either --iso <path> or --guest <{'|'.join(VALID_GUESTS)}>")
        guest = args.guest.lower()
        arch = (args.arch or ("x86" if guest in ("win2k", "winxp", "longhorn") else "x64")).lower()
        version_spec = (args.build or "").strip()
        is_server = False
        nt_check = parse_nt_version(version_spec, guest_hint=guest, arch_hint=arch)
        cls_check = classify_windows_version(nt_check.major, nt_check.minor, nt_check.build, arch=arch)
        support_tier = cls_check.support_tier
        advisories.extend(cls_check.advisories)
        vm_name = validate_vm_name(args.name or f"{guest}-{arch}")

    if guest not in VALID_GUESTS:
        raise ValueError(f"Unsupported guest {guest!r} (valid: {', '.join(VALID_GUESTS)})")
    if arch not in VALID_ARCHES:
        raise ValueError(f"Unsupported arch {arch!r} (valid: {', '.join(VALID_ARCHES)})")

    base_prof = default_hardware_profile(
        guest,
        arch,
        version_spec,
        is_server=is_server,
        has_efi_boot_x64=(inspection.has_efi_boot_x64 if inspection is not None else True),
    )
    caps = base_prof.capabilities
    chipset = args.chipset or base_prof.chipset
    if args.storage:
        storage_bus = args.storage
    elif chipset != "q35" and base_prof.storage_bus == "nvme":
        storage_bus = "ahci"
    else:
        storage_bus = base_prof.storage_bus
    network_adapter = args.network or base_prof.network_adapter
    audio_device = args.audio or base_prof.audio_device
    windows_gpu = args.gpu or base_prof.windows_gpu
    firmware = args.firmware or base_prof.firmware_source
    cpu_count = args.cpu if args.cpu is not None else base_prof.cpu_count
    memory_mib = args.memory if args.memory is not None else base_prof.memory_mib
    disk_gib = args.disk_gb if args.disk_gb is not None else base_prof.disk_gib

    # Continuous capability-driven hardware validations
    validate_memory_mib(arch, memory_mib)
    if not (1 <= cpu_count <= 64):
        raise ValueError(f"CPUCount ({cpu_count}) must be 1..64")
    if not (8 <= disk_gib <= 2048):
        raise ValueError(f"DiskGiB ({disk_gib}) must be 8..2048")
    if firmware == "ovmf-x64":
        if not caps.supports_ovmf64:
            raise ValueError(
                f"Firmware ovmf-x64 requires 64-bit Windows build >= {BUILD_SUPPORTS_OVMF64} "
                f"(got {guest} {arch} build {base_prof.build})"
            )
        if inspection is not None and not inspection.has_efi_boot_x64:
            raise ValueError(
                f"ISO {inspection.iso_path} lacks efi/boot/bootx64.efi; use --firmware seabios."
            )
    if chipset == "q35" and not caps.allows_q35:
        raise ValueError(
            f"Windows build {base_prof.build} ({guest}) acpi.sys does not support Q35 (requires >= {BUILD_INBOX_AHCI}); use --chipset pc"
        )
    if storage_bus == "nvme" and not caps.has_inbox_nvme and args.driver_dir is None:
        raise ValueError(
            f"StorageBus=nvme requires Windows build >= {BUILD_INBOX_NVME} for in-box stornvme.sys "
            f"(or pass --driver-dir); got {guest} build {base_prof.build}"
        )
    if storage_bus == "ahci" and not caps.has_inbox_ahci and args.driver_dir is None:
        raise ValueError(
            f"Windows build {base_prof.build} ({guest}) lacks in-box AHCI driver (requires >= {BUILD_INBOX_AHCI}); "
            "use --storage ide (or pass --driver-dir)"
        )

    retina_override = getattr(args, "retina", None)
    retina_enabled = base_prof.retina_enabled if retina_override is None else bool(retina_override)
    auto_display_scaling = retina_enabled if retina_override is not None else base_prof.auto_display_scaling
    display_mode = "space" if retina_enabled else "scaled"

    vram_override = getattr(args, "vram_mib", None)
    host_mem_mib = host_physical_memory_mib()
    vram_mib = (
        int(vram_override)
        if vram_override is not None
        else default_vram_mib(arch, host_mem_mib, build=base_prof.nt_version.build)
    )
    validate_vram_mib(arch, vram_mib, host_mem_mib, build=base_prof.nt_version.build)

    shared_folder_backend = getattr(args, "shared_folder_backend", None) or "auto"
    if shared_folder_backend not in VALID_SHARED_FOLDER_BACKENDS:
        raise ValueError(
            f"Unsupported SharedFolderBackend {shared_folder_backend!r} "
            f"(valid: {', '.join(VALID_SHARED_FOLDER_BACKENDS)})"
        )

    tpm_override = getattr(args, "tpm", None)
    if tpm_override is True:
        if not caps.supports_tpm2:
            raise ValueError(
                f"Virtual TPM 2.0 (--tpm) requires 64-bit Windows build >= {BUILD_SUPPORTS_OVMF64} "
                f"with UEFI (got {guest} {arch} build {base_prof.build})."
            )
        if firmware != "ovmf-x64":
            raise ValueError(
                "Virtual TPM 2.0 (--tpm) requires UEFI firmware (--firmware ovmf-x64); "
                "SeaBIOS does not support virtual TPM 2.0."
            )
        tpm_enabled = True
    elif tpm_override is False:
        tpm_enabled = False
    else:
        tpm_enabled = default_tpm_enabled(caps, firmware)

    profile = WindowsHardwareProfile(
        guest=guest,
        arch=arch,
        nt_version=base_prof.nt_version,
        build=base_prof.build,
        guest_version=base_prof.guest_version,
        chipset=chipset,
        storage_bus=storage_bus,
        network_adapter=network_adapter,
        audio_device=audio_device,
        windows_gpu=windows_gpu,
        firmware_source=firmware,
        cpu_count=cpu_count,
        memory_mib=memory_mib,
        disk_gib=disk_gib,
        modern_https=base_prof.modern_https,
        display_refresh_rate=base_prof.display_refresh_rate,
        retina_enabled=retina_enabled,
        auto_display_scaling=auto_display_scaling,
        display_mode=display_mode,
        capabilities=caps,
        vram_mib=vram_mib,
        shared_folder_backend=shared_folder_backend,
        tpm_enabled=tpm_enabled,
    )

    library = args.library.expanduser().resolve()
    machines_dir = library / "Machines"
    machines_dir.mkdir(parents=True, exist_ok=True)
    destination = machines_dir / f"{vm_name}.vintelmac"
    if destination.exists() and not args.overwrite:
        raise FileExistsError(f"VM bundle already exists: {destination} (pass --overwrite to replace)")

    qemu_img = find_qemu_img(args.qemu_img)
    identifier = str(uuid.uuid4()).upper()
    ssh_port, smb_port = allocate_forward_ports(machines_dir, exclude_bundle=destination)

    stage = machines_dir / f".{identifier}.creating"
    stage.mkdir(parents=True, exist_ok=False)
    try:
        for sub in ("Disks", "State", "Logs"):
            (stage / sub).mkdir(parents=True, exist_ok=True)

        disk_path = stage / "Disks" / "System.qcow2"
        if requires_prealigned_mbr(caps):
            mbr_path = stage / "Disks" / ".mbr.raw"
            write_aligned_fat32_seed_image(mbr_path, disk_gib)
            convert_cmd = [str(qemu_img), "convert", "-f", "raw", "-O", "qcow2"]
            if args.extended_l2:
                convert_cmd.extend(["-o", "extended_l2=on"])
            convert_cmd.extend([str(mbr_path), str(disk_path)])
            try:
                res_convert = subprocess.run(convert_cmd, capture_output=True, text=True)
            finally:
                mbr_path.unlink(missing_ok=True)
            log_parts = [f"$ {' '.join(convert_cmd)}\n{res_convert.stdout}\n{res_convert.stderr}\n"]
            if res_convert.returncode != 0:
                (stage / "Logs" / "CreateDisk.log").write_text("\n".join(log_parts), encoding="utf-8")
                raise RuntimeError(
                    f"qemu-img convert (pre-aligned MBR) failed ({res_convert.returncode}): {res_convert.stderr}"
                )
            resize_cmd = [str(qemu_img), "resize", "-f", "qcow2", str(disk_path), f"{disk_gib}G"]
            res_resize = subprocess.run(resize_cmd, capture_output=True, text=True)
            log_parts.append(f"$ {' '.join(resize_cmd)}\n{res_resize.stdout}\n{res_resize.stderr}\n")
            (stage / "Logs" / "CreateDisk.log").write_text("\n".join(log_parts), encoding="utf-8")
            if res_resize.returncode != 0:
                raise RuntimeError(
                    f"qemu-img resize (pre-aligned MBR) failed ({res_resize.returncode}): {res_resize.stderr}"
                )
        else:
            qimg_cmd = [str(qemu_img), "create", "-f", "qcow2"]
            if args.extended_l2:
                qimg_cmd.extend(["-o", "extended_l2=on"])
            qimg_cmd.extend([str(disk_path), f"{disk_gib}G"])
            res_disk = subprocess.run(qimg_cmd, capture_output=True, text=True)
            (stage / "Logs" / "CreateDisk.log").write_text(
                f"$ {' '.join(qimg_cmd)}\n{res_disk.stdout}\n{res_disk.stderr}\n", encoding="utf-8"
            )
            if res_disk.returncode != 0:
                raise RuntimeError(f"qemu-img create failed ({res_disk.returncode}): {res_disk.stderr}")

        express_enabled = args.express and inspection is not None
        express_iso_rel: Optional[str] = None
        express_floppy_rel: Optional[str] = None
        express_meta: Dict[str, Any] = {}

        if express_enabled:
            assert inspection is not None
            is_nt5_express = inspection.installer_kind == "xp" or not version_at_least_build(
                profile.nt_version, BUILD_INBOX_AHCI
            )
            win_tz, xp_tz = resolve_timezone(args.timezone)
            comp_name = sanitize_computer_name(args.computer_name or f"VAG-{guest}-{arch}")
            username = validate_windows_username(args.username)
            password = validate_windows_password(args.password, is_nt5=is_nt5_express)
            user_product_key = normalize_product_key(args.product_key)
            auto_logon_pref = bool(getattr(args, "auto_logon", True))
            keep_auto_logon = (not password) or auto_logon_pref
            sku_id_preview = target_image.sku_id if target_image else inspection.recommended_sku
            enable_aero = (not is_nt5_express) and should_enable_aero_for_edition(
                guest, profile.nt_version.build, sku_id_preview, is_server
            )

            gt_mode = args.guest_tools
            gt_src: Optional[Path] = None
            if gt_mode == "skip":
                gt_src = None
            elif gt_mode in ("auto", "nodriver"):
                gt_src = find_default_guest_tools()
            else:
                gt_src = Path(gt_mode).expanduser().resolve()
                if not gt_src.exists():
                    raise FileNotFoundError(f"Guest Tools path not found: {gt_src}")
                gt_mode = "auto"

            autounattend_bytes: Optional[bytes] = None
            if is_nt5_express:
                # NT 5.x (Win2k/Whistler/XP x86 & x64/Server 2003) & Longhorn pre-reset: 1.44 MB FAT12 WINNT.SIF
                xp_meta = inspection.xp
                lang_grp = xp_meta.language_group if xp_meta else "1"
                loc_hex = xp_meta.locale_hex if xp_meta else "00000409"
                xp_input = (args.input_locale or (xp_meta.input_locale if xp_meta else "0409:00000409")).replace(";", ",")
                if args.add_us_keyboard and "0409:00000409" not in xp_input.lower():
                    xp_input = f"{xp_input},0409:00000409"
                winnt_sif = build_xp_winnt_sif(
                    language_group=lang_grp,
                    locale_hex=loc_hex,
                    input_locale=xp_input,
                    xp_timezone_index=xp_tz,
                    full_name=username,
                    computer_name=comp_name,
                    product_key=user_product_key or None,
                    build=profile.nt_version.build,
                )
                floppy_bytes = build_fat12_floppy_bytes({"WINNT.SIF": winnt_sif})
                floppy_path = stage / "State" / "VAGExpressXP.img"
                _write_protected_bytes(floppy_path, floppy_bytes)
                express_floppy_rel = "State/VAGExpressXP.img"
                express_meta["xp_floppy"] = {
                    "path": str(destination / express_floppy_rel),
                    "size_bytes": len(floppy_bytes),
                    "unattend_mode": "FullUnattended" if user_product_key else "DefaultHide",
                    "channel": xp_meta.channel if xp_meta else "Unknown",
                }
            else:
                img_idx = target_image.index if target_image else (inspection.recommended_index or 1)
                sku_id = target_image.sku_id if target_image else inspection.recommended_sku
                install_lang = (
                    (target_image.default_language if target_image else "")
                    or inspection.default_language
                    or "en-US"
                )
                winpe_lang = inspection.winpe_default_language or install_lang
                sys_locale = args.system_locale or install_lang
                usr_locale = args.user_locale or install_lang
                in_locale = resolve_input_locale(install_lang, args.input_locale, args.add_us_keyboard)
                channel = inspection.ei_cfg.channel if inspection.ei_cfg else ""
                vl = inspection.ei_cfg.vl if inspection.ei_cfg else None
                pkey = resolve_product_key(
                    guest,
                    sku_id,
                    channel,
                    vl,
                    user_product_key or None,
                    build=profile.nt_version.build,
                    is_preview=inspection.is_preview,
                    is_server=is_server,
                )
                autounattend_bytes = build_autounattend_xml(
                    guest=guest,
                    arch=arch,
                    image_index=img_idx,
                    winpe_lang=winpe_lang,
                    install_lang=install_lang,
                    input_locale=in_locale,
                    system_locale=sys_locale,
                    user_locale=usr_locale,
                    windows_timezone=win_tz,
                    username=username,
                    password=password,
                    computer_name=comp_name,
                    product_key=pkey,
                    firmware=firmware,
                    build=profile.nt_version.build,
                    nt_version=profile.nt_version,
                    has_winpe_drivers=args.driver_dir is not None,
                    auto_logon=keep_auto_logon,
                    tpm_enabled=profile.tpm_enabled,
                    memory_mib=profile.memory_mib,
                    disk_gib=profile.disk_gib,
                )
                win11_bypasses: List[str] = []
                if version_at_least_build(profile.nt_version, BUILD_WIN11_MIN):
                    if firmware != "ovmf-x64" or not profile.tpm_enabled:
                        win11_bypasses.append("BypassTPMCheck")
                    if firmware != "ovmf-x64":
                        win11_bypasses.append("BypassSecureBootCheck")
                    if profile.memory_mib < 4096:
                        win11_bypasses.append("BypassRAMCheck")
                    if profile.disk_gib < 64:
                        win11_bypasses.append("BypassStorageCheck")
                express_meta["autounattend"] = {
                    "image_index": img_idx,
                    "sku_id": sku_id,
                    "winpe_lang": winpe_lang,
                    "install_lang": install_lang,
                    "input_locale": in_locale,
                    "timezone": win_tz,
                    "firmware": firmware,
                    "tpm_enabled": profile.tpm_enabled,
                    "has_product_key": bool(pkey),
                    "keep_auto_logon": keep_auto_logon,
                    "enable_aero": enable_aero,
                    "win11_labconfig_bypass": bool(win11_bypasses),
                    "win11_labconfig_keys": win11_bypasses,
                }

            updates_mode = getattr(args, "windows_updates", "auto") or "auto"
            if is_server and guest == "vista":
                updates_mode = "skip"
            staged_updates: List[Dict[str, Any]] = []
            try:
                staged_updates, updates_meta = ensure_updates_staged(
                    guest=guest,
                    arch=arch,
                    build=profile.nt_version.build,
                    mode=updates_mode,
                    cache_dir=getattr(args, "updates_cache_dir", None),
                    seed_dir=getattr(args, "updates_seed_dir", None),
                    catalog_path=getattr(args, "updates_catalog", None),
                )
            except UpdateNetworkError as exc:
                if updates_mode != "auto":
                    raise
                fallback_note = (
                    "(DirectX 11 / Direct2D Platform Update and TLS 1.2 will not be pre-installed until applied later)."
                    if guest == "vista"
                    else "(shared folders will fall back to WebDAV until updates are installed)."
                )
                advisories.append(
                    f"Windows updates could not be staged ({exc}); continuing without bundled updates "
                    f"{fallback_note}"
                )
                print(f"warning: {exc}", file=sys.stderr)
                updates_meta = {
                    "mode": updates_mode,
                    "status": "offline-fallback",
                    "error": str(exc),
                    "bundled_count": 0,
                }
            express_meta["windows_updates"] = updates_meta

            iso_out = stage / "State" / "VAGExpressSetup.iso"
            iso_info = build_express_setup_iso(
                output_iso=iso_out,
                guest=guest,
                arch=arch,
                build=profile.build,
                installer_kind=inspection.installer_kind,
                autounattend_bytes=autounattend_bytes,
                guest_tools_mode=gt_mode,
                guest_tools_source=gt_src,
                with_harness=args.with_harness,
                harness_dir=args.harness_dir,
                driver_dir=args.driver_dir,
                compact_os=args.compact_os,
                cleanup_dism=args.cleanup_dism,
                auto_reboot=not args.no_auto_reboot,
                username=username,
                password=password,
                staged_updates=staged_updates,
                keep_auto_logon=keep_auto_logon,
                enable_aero=enable_aero,
            )
            express_iso_rel = "State/VAGExpressSetup.iso"
            express_meta["express_iso"] = {
                **iso_info,
                "path": str(destination / express_iso_rel),
            }
            if not is_nt5_express:
                # Persist State/ExpressInstall.plist (SchemaVersion=1, zero secrets) matching VIMExpressInstallState.m.
                now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                winpe_servicing_used = bool(iso_info.get("winpe_servicing"))
                express_state_dict: Dict[str, Any] = {
                    "SchemaVersion": 1,
                    "Phase": "booting_installer",
                    "LastLogicalPhase": "booting_installer",
                    "Substatus": "",
                    "StepIndex": 0,
                    "TotalSteps": 0,
                    "HighWaterProgress": 0.05,
                    "RebootCount": 0,
                    "InRebootTransition": False,
                    "ExpectsUpdates": bool(staged_updates) and not winpe_servicing_used,
                    "StagedUpdateCount": 0 if winpe_servicing_used else len(staged_updates),
                    "ExpectsAero": enable_aero,
                    "KeepAutoLogon": keep_auto_logon,
                    "HasPassword": bool(password),
                    "ISOStagedOnGuest": False,
                    "ManualTakeover": False,
                    "UserDismissedOverlay": False,
                    "AccumulatedActiveSeconds": 0.0,
                    "LastUpdatedUTC": now_utc,
                    "LastError": "",
                    "AeroFallback": False,
                }
                if args.iso is not None:
                    express_state_dict["OriginalInstallerISO"] = str(args.iso.expanduser().resolve())
                (stage / "State" / "ExpressInstall.plist").write_bytes(
                    plistlib.dumps(express_state_dict, fmt=plistlib.FMT_XML, sort_keys=True)
                )

        install_state = "express-installing" if express_enabled else "installed"
        plist_dict = _create_machine_plist(
            identifier=identifier,
            profile=profile,
            disk_gib=disk_gib,
            ssh_port=ssh_port,
            smb_port=smb_port,
            optical_media=str(args.iso.expanduser().resolve()) if args.iso else None,
            express_setup_iso=express_iso_rel,
            express_floppy=express_floppy_rel,
            install_state=install_state,
        )
        (stage / "Machine.plist").write_bytes(plistlib.dumps(plist_dict, fmt=plistlib.FMT_XML, sort_keys=True))
        _publish_bundle_atomic(stage, destination, overwrite=args.overwrite)
    except Exception:
        shutil.rmtree(stage, ignore_errors=True)
        raise

    return {
        "vm_bundle": str(destination),
        "identifier": identifier,
        "support_tier": support_tier,
        "advisories": advisories,
        "machine_plist": plist_dict,
        "express": express_meta,
    }


def cmd_inspect(args: argparse.Namespace) -> int:
    try:
        res = iso_inspect.inspect_iso(args.iso, preferred_arch=args.arch)
    except ISOInspectError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(iso_inspect.format_inspection_summary(res))
    return 0 if res.supported else 1


def cmd_create(args: argparse.Namespace) -> int:
    result = create_vm_from_args(args)
    if getattr(args, "launch", False):
        app_binary = find_app_binary(getattr(args, "app", None))
        diag_dir_arg = getattr(args, "diag_dir", None)
        if diag_dir_arg is not None:
            diag_path: Optional[Path] = diag_dir_arg.expanduser().resolve()
            diag_path.mkdir(parents=True, exist_ok=True)
        else:
            diag_path = None
        foreground = bool(getattr(args, "foreground", False))
        launch_cmd = build_launch_command(
            app_binary,
            Path(result["vm_bundle"]),
            foreground=foreground,
            diag_dir=diag_path,
        )
        proc = subprocess.Popen(
            launch_cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        result["launch"] = {
            "pid": proc.pid,
            "background": not foreground,
            "argv": launch_cmd,
        }
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        p = result["machine_plist"]
        print(f"Created VM: {result['vm_bundle']} (tier={result['support_tier']})")
        print(
            f"  Profile: {p['Guest']} {p['GuestArch']} (NT {p['GuestVersion']}, build {p['GuestBuild']}) | "
            f"{p['MachineChipset']} | {p['StorageBus']} | {p['NetworkAdapter']} | "
            f"{p['AudioDevice']} | {p['WindowsGPU']} | {p['FirmwareSource']} | "
            f"TPM2={'on' if p.get('TPMEnabled') else 'off'}"
        )
        print(
            f"  Compute: {p['CPUCount']} vCPU, {p['MemoryMiB']} MiB RAM, {p['DiskGiB']} GiB Disk | "
            f"SSH={p['SSHPort']} SMB={p['FileSharingPort']}"
        )
        print(f"  State:   InstallState={p['InstallState']}")
        if p.get("ExpressSetupISO"):
            print(f"  Media:   ExpressSetupISO={p['ExpressSetupISO']}")
        if p.get("ExpressFloppy"):
            print(f"  Floppy:  ExpressFloppy={p['ExpressFloppy']}")
        if result.get("launch"):
            mode = "background" if result["launch"]["background"] else "foreground"
            print(f"  Launch:  pid={result['launch']['pid']} ({mode})")
        for adv in result.get("advisories", []):
            print(f"  Note:    {adv}")
    return 0


def cmd_batch(args: argparse.Namespace) -> int:
    iso_dir = args.iso_dir.expanduser().resolve()
    if not iso_dir.is_dir():
        raise FileNotFoundError(f"ISO directory not found: {iso_dir}")
    want_arches = {a.strip().lower() for a in args.arch.split(",") if a.strip()}
    want_guests = {g.strip().lower() for g in args.guests.split(",") if g.strip()} if args.guests else set()

    isos = sorted(iso_dir.rglob("*.iso"))
    created: List[Dict[str, Any]] = []
    skipped: List[Dict[str, Any]] = []
    used_names = set()

    for iso in isos:
        try:
            info = iso_inspect.inspect_iso(iso)
        except ISOInspectError as exc:
            skipped.append({"iso": str(iso), "reason": f"INSPECT_ERROR: {exc}"})
            continue
        if not info.supported:
            skipped.append({"iso": str(iso), "reason": info.unsupported_reason, "message": info.unsupported_message})
            continue
        if want_arches and info.arch not in want_arches:
            skipped.append({"iso": str(iso), "reason": f"ARCH_FILTERED ({info.arch})"})
            continue
        if want_guests and info.guest not in want_guests:
            skipped.append({"iso": str(iso), "reason": f"GUEST_FILTERED ({info.guest})"})
            continue

        vm_name = _default_vm_name_from_inspection(info)
        if vm_name in used_names:
            vm_name = f"{vm_name} ({info.default_language})"
        idx_suffix = 2
        base_vm_name = vm_name
        while vm_name in used_names:
            vm_name = f"{base_vm_name} {idx_suffix}"
            idx_suffix += 1
        used_names.add(vm_name)

        if args.dry_run:
            created.append(
                {
                    "iso": str(iso),
                    "planned_name": vm_name,
                    "guest": info.guest,
                    "arch": info.arch,
                    "build": info.build,
                    "support_tier": info.support_tier,
                    "recommended_index": info.recommended_index,
                    "language": info.default_language,
                }
            )
            continue

        create_ns = argparse.Namespace(
            iso=iso,
            name=vm_name,
            guest=None,
            arch=None,
            build=None,
            library=args.library,
            edition="auto",
            express=args.express,
            username=args.username,
            password=args.password,
            computer_name=None,
            product_key=None,
            timezone=args.timezone,
            input_locale=None,
            user_locale=None,
            system_locale=None,
            add_us_keyboard=args.add_us_keyboard,
            cpu=None,
            memory=None,
            disk_gb=None,
            chipset=None,
            storage=None,
            network=None,
            audio=None,
            gpu=None,
            vram_mib=None,
            shared_folder_backend=None,
            firmware=None,
            tpm=None,
            driver_dir=None,
            guest_tools=args.guest_tools,
            windows_updates=getattr(args, "windows_updates", "auto"),
            updates_cache_dir=getattr(args, "updates_cache_dir", None),
            updates_seed_dir=getattr(args, "updates_seed_dir", None),
            updates_catalog=getattr(args, "updates_catalog", None),
            with_harness=args.with_harness,
            harness_dir=args.harness_dir,
            compact_os=args.compact_os,
            cleanup_dism=False,
            no_auto_reboot=False,
            extended_l2=args.extended_l2,
            qemu_img=args.qemu_img,
            overwrite=args.overwrite,
            json=False,
        )
        created.append(create_vm_from_args(create_ns, pre_inspected=info))

    summary = {"total_isos": len(isos), "created": created, "skipped": skipped, "dry_run": args.dry_run}
    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        verb = "Planned" if args.dry_run else "Created"
        print(f"Batch scan ({iso_dir}): {len(isos)} ISOs found, {len(created)} {verb.lower()}, {len(skipped)} skipped.")
        for item in created:
            if args.dry_run:
                print(
                    f"  [+] {item['planned_name']} ({item['guest']} {item['arch']} build={item['build']} "
                    f"tier={item['support_tier']} idx={item['recommended_index']} lang={item['language']})"
                )
            else:
                p = item["machine_plist"]
                print(f"  [+] {item['vm_bundle']} ({p['Guest']} {p['GuestArch']} build={p['GuestBuild']})")
        for item in skipped:
            print(f"  [-] SKIP {Path(item['iso']).name}: {item['reason']}")
    return 0


def cmd_seal_base(args: argparse.Namespace) -> int:
    vm_bundle = args.vm_bundle.expanduser().resolve()
    plist_path = vm_bundle / "Machine.plist"
    if not plist_path.is_file():
        raise FileNotFoundError(f"Machine.plist not found in {vm_bundle}")
    cfg = plistlib.loads(plist_path.read_bytes())
    src_disk_rel = cfg.get("Disk", "Disks/System.qcow2")
    src_disk = (vm_bundle / src_disk_rel).resolve()
    if not src_disk.is_file():
        raise FileNotFoundError(f"Source disk not found: {src_disk}")

    qemu_img = find_qemu_img(args.qemu_img)
    disk_info = _qemu_img_info(qemu_img, src_disk)

    if args.bases_dir:
        bases_dir = args.bases_dir.expanduser().resolve()
    else:
        if vm_bundle.parent.name == "Machines":
            bases_dir = vm_bundle.parent.parent / "Bases"
        else:
            bases_dir = args.library.expanduser().resolve() / "Bases"
    bases_dir.mkdir(parents=True, exist_ok=True)

    guest = str(cfg.get("Guest", "windows"))
    arch = str(cfg.get("GuestArch", "x64"))
    base_stem = args.base_name or f"{guest}-{arch}-clean"
    if base_stem.endswith(".base.qcow2"):
        base_stem = base_stem[: -len(".base.qcow2")]
    elif base_stem.endswith(".qcow2"):
        base_stem = base_stem[: -len(".qcow2")]

    final_base = bases_dir / f"{base_stem}.base.qcow2"
    meta_plist = bases_dir / f"{base_stem}.base.plist"
    if final_base.exists():
        if not args.overwrite:
            raise FileExistsError(f"Golden Base already exists: {final_base} (pass --overwrite to replace)")
        os.chmod(final_base, 0o644)

    tmp_base = bases_dir / f".{base_stem}.{os.getpid()}.tmp.qcow2"
    try:
        convert_cmd = [
            str(qemu_img),
            "convert",
            "-f",
            disk_info.get("format", "qcow2"),
            "-O",
            "qcow2",
            "-S",
            "4k",
            "-c",
            "-o",
            "compression_type=zlib",
            str(src_disk),
            str(tmp_base),
        ]
        res = subprocess.run(convert_cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"qemu-img convert failed ({res.returncode}): {res.stderr}")
        os.chmod(tmp_base, 0o444)
        os.replace(tmp_base, final_base)
    except Exception:
        if tmp_base.exists():
            os.chmod(tmp_base, 0o644)
            tmp_base.unlink(missing_ok=True)
        raise

    sidecar = dict(cfg)
    for transient in (
        "Identifier",
        "SSHPort",
        "FileSharingPort",
        "OpticalMedia",
        "AdditionalMedia",
        "ExpressSetupISO",
        "ExpressFloppy",
        "MACAddress",
    ):
        sidecar.pop(transient, None)
    sidecar["InstallState"] = "installed"
    sidecar["SealedBaseFilename"] = final_base.name
    sidecar["SealedUTC"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    _atomic_write_bytes(meta_plist, plistlib.dumps(sidecar, fmt=plistlib.FMT_XML, sort_keys=True))

    converted_overlay = False
    if args.convert_vm_to_overlay:
        rel_backing = os.path.relpath(final_base, src_disk.parent)
        tmp_overlay = src_disk.parent / f".System.{os.getpid()}.overlay.qcow2"
        try:
            ov_cmd = [
                str(qemu_img),
                "create",
                "-f",
                "qcow2",
                "-o",
                "extended_l2=on",
                "-F",
                "qcow2",
                "-b",
                rel_backing,
                str(tmp_overlay),
            ]
            subprocess.run(ov_cmd, check=True, capture_output=True, text=True)
            os.replace(tmp_overlay, src_disk)
            converted_overlay = True
        except Exception:
            tmp_overlay.unlink(missing_ok=True)
            raise

    out_info = _qemu_img_info(qemu_img, final_base)
    result = {
        "base_path": str(final_base),
        "meta_plist": str(meta_plist),
        "virtual_size": out_info.get("virtual-size"),
        "actual_size": out_info.get("actual-size"),
        "mode": oct(final_base.stat().st_mode & 0o777),
        "converted_vm_to_overlay": converted_overlay,
    }
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"Sealed Golden Base: {final_base} (mode={result['mode']})")
        print(f"  Sidecar: {meta_plist}")
        print(f"  Size:    actual={result['actual_size']} B / virtual={result['virtual_size']} B")
        if converted_overlay:
            print(f"  Overlay: converted {src_disk} -> relative backing {os.path.relpath(final_base, src_disk.parent)}")
    return 0


def cmd_clone(args: argparse.Namespace) -> int:
    base_arg = args.base.expanduser().resolve()
    template_cfg: Optional[Dict[str, Any]] = None

    if base_arg.is_dir() and base_arg.suffix == ".vintelmac":
        tpl_plist = base_arg / "Machine.plist"
        if not tpl_plist.is_file():
            raise FileNotFoundError(f"Machine.plist not found in {base_arg}")
        template_cfg = plistlib.loads(tpl_plist.read_bytes())
        base_disk = (base_arg / template_cfg.get("Disk", "Disks/System.qcow2")).resolve()
    elif base_arg.is_file():
        base_disk = base_arg
        sidecar_candidates = [
            base_disk.with_suffix(".plist"),
            Path(str(base_disk).removesuffix(".qcow2") + ".plist"),
        ]
        if args.template_vm:
            tpl_plist = args.template_vm.expanduser().resolve() / "Machine.plist"
            if not tpl_plist.is_file():
                raise FileNotFoundError(f"Template Machine.plist not found: {tpl_plist}")
            template_cfg = plistlib.loads(tpl_plist.read_bytes())
        else:
            for cand in sidecar_candidates:
                if cand.is_file():
                    template_cfg = plistlib.loads(cand.read_bytes())
                    break
    else:
        raise FileNotFoundError(f"Base image or VM bundle not found: {base_arg}")

    if not base_disk.is_file():
        raise FileNotFoundError(f"Backing disk file not found: {base_disk}")

    qemu_img = find_qemu_img(args.qemu_img)
    base_info = _qemu_img_info(qemu_img, base_disk)
    base_format = base_info.get("format", "qcow2")
    virtual_gib = max(8, int((base_info.get("virtual-size", 64 * 1024**3) + (1024**3 - 1)) // (1024**3)))

    vm_name = validate_vm_name(args.name)
    library = args.library.expanduser().resolve()
    machines_dir = library / "Machines"
    machines_dir.mkdir(parents=True, exist_ok=True)
    destination = machines_dir / f"{vm_name}.vintelmac"
    if destination.exists() and not args.overwrite:
        raise FileExistsError(f"VM bundle already exists: {destination} (pass --overwrite to replace)")

    identifier = str(uuid.uuid4()).upper()
    ssh_port, smb_port = allocate_forward_ports(machines_dir, exclude_bundle=destination)

    if template_cfg is not None:
        cfg = dict(template_cfg)
        for drop in ("Name", "MACAddress", "ExpressSetupISO", "ExpressFloppy", "SealedBaseFilename", "SealedUTC"):
            cfg.pop(drop, None)
        cfg.update(
            FormatVersion=1,
            Identifier=identifier,
            Disk="Disks/System.qcow2",
            DiskGiB=int(cfg.get("DiskGiB", virtual_gib)),
            InstallState="installed",
            OpticalMedia="",
            AdditionalMedia=[],
            SSHEnabled=True,
            SSHPort=ssh_port,
            FileSharingEnabled=True,
            FileSharingPort=smb_port,
        )
        if args.guest:
            cfg["Guest"] = args.guest
        if args.arch:
            cfg["GuestArch"] = args.arch
    else:
        if not args.guest:
            raise ValueError(
                f"No sidecar .plist found for {base_disk}; provide --guest (and optional --arch) or --template-vm"
            )
        arch = (args.arch or ("x86" if args.guest in ("win2k", "winxp", "longhorn") else "x64")).lower()
        prof = default_hardware_profile(args.guest, arch)
        cfg = _create_machine_plist(
            identifier=identifier,
            profile=prof,
            disk_gib=virtual_gib,
            ssh_port=ssh_port,
            smb_port=smb_port,
            optical_media=None,
            express_setup_iso=None,
            express_floppy=None,
            install_state="installed",
        )

    stage = machines_dir / f".{identifier}.cloning"
    stage.mkdir(parents=True, exist_ok=False)
    try:
        for sub in ("Disks", "State", "Logs"):
            (stage / sub).mkdir(parents=True, exist_ok=True)
        final_disk_dir = destination / "Disks"
        rel_backing = os.path.relpath(base_disk, final_disk_dir)
        stage_disk = stage / "Disks" / "System.qcow2"
        create_cmd = [str(qemu_img), "create", "-f", "qcow2"]
        if args.extended_l2:
            create_cmd.extend(["-o", "extended_l2=on"])
        create_cmd.extend(["-F", base_format, "-b", rel_backing, str(stage_disk)])
        res = subprocess.run(create_cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"qemu-img create overlay failed ({res.returncode}): {res.stderr}")

        (stage / "Machine.plist").write_bytes(plistlib.dumps(cfg, fmt=plistlib.FMT_XML, sort_keys=True))
        _publish_bundle_atomic(stage, destination, overwrite=args.overwrite)
    except Exception:
        shutil.rmtree(stage, ignore_errors=True)
        raise

    result = {
        "vm_bundle": str(destination),
        "identifier": identifier,
        "backing_file_relative": rel_backing,
        "backing_file_resolved": str(base_disk),
        "extended_l2": bool(args.extended_l2),
        "machine_plist": cfg,
    }
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"Cloned Overlay VM: {destination}")
        print(f"  Backing: {rel_backing} (-> {base_disk})")
        print(f"  Options: extended_l2={'on' if args.extended_l2 else 'off'} | SSH={ssh_port} SMB={smb_port}")
    return 0


def cmd_reset_overlay(args: argparse.Namespace) -> int:
    vm_bundle = args.vm_bundle.expanduser().resolve()
    plist_path = vm_bundle / "Machine.plist"
    if not plist_path.is_file():
        raise FileNotFoundError(f"Machine.plist not found in {vm_bundle}")
    cfg = plistlib.loads(plist_path.read_bytes())
    disk_path = (vm_bundle / cfg.get("Disk", "Disks/System.qcow2")).resolve()
    if not disk_path.is_file():
        raise FileNotFoundError(f"Overlay disk not found: {disk_path}")

    qemu_img = find_qemu_img(args.qemu_img)
    info = _qemu_img_info(qemu_img, disk_path)
    backing_rel = info.get("backing-filename")
    if not backing_rel:
        raise RuntimeError(f"Refusing to reset standalone disk without a backing file: {disk_path}")
    backing_fmt = info.get("backing-filename-format") or "qcow2"
    resolved_backing = (disk_path.parent / backing_rel).resolve()
    if not resolved_backing.is_file():
        raise FileNotFoundError(
            f"Backing file does not exist ({backing_rel} -> {resolved_backing}); aborting reset."
        )

    ext_l2 = bool(info.get("format-specific", {}).get("data", {}).get("extended-l2", False))
    if args.extended_l2 is not None:
        ext_l2 = args.extended_l2

    tmp_disk = disk_path.parent / f".System.{os.getpid()}.reset.qcow2"
    try:
        cmd = [str(qemu_img), "create", "-f", "qcow2"]
        if ext_l2:
            cmd.extend(["-o", "extended_l2=on"])
        cmd.extend(["-F", backing_fmt, "-b", backing_rel, str(tmp_disk)])
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"qemu-img create failed during reset ({res.returncode}): {res.stderr}")
        os.replace(tmp_disk, disk_path)
    except Exception:
        tmp_disk.unlink(missing_ok=True)
        raise

    result = {
        "vm_bundle": str(vm_bundle),
        "disk": str(disk_path),
        "backing_file_relative": backing_rel,
        "backing_file_resolved": str(resolved_backing),
        "extended_l2": ext_l2,
    }
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"Reset Overlay VM: {vm_bundle}")
        print(f"  Backing: {backing_rel} (-> {resolved_backing}), extended_l2={'on' if ext_l2 else 'off'}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vag-vm-create",
        description="ChimeraVM universal Windows VM creator & Golden Base lifecycle CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ins = sub.add_parser("inspect", help="Read-only fingerprint inspection of any Windows ISO")
    p_ins.add_argument("iso", type=Path, help="Path to a Windows .iso image")
    p_ins.add_argument("--arch", choices=VALID_ARCHES, default=None, help="Preferred arch for dual-arch AIO ISOs")
    p_ins.add_argument("--json", action="store_true", help="Emit JSON output")
    p_ins.set_defaults(func=cmd_inspect)

    p_cr = sub.add_parser("create", help="Create a Windows .vintelmac VM bundle (with optional Express media)")
    p_cr.add_argument("--iso", type=Path, default=None, help="Windows installer ISO (inspected read-only)")
    p_cr.add_argument("--name", type=str, default=None, help="VM bundle display name")
    p_cr.add_argument("--guest", choices=VALID_GUESTS, default=None, help="Guest family (when omitting --iso)")
    p_cr.add_argument("--arch", choices=VALID_ARCHES, default=None, help="Guest architecture (also selects arch on AIO ISOs)")
    p_cr.add_argument("--build", type=str, default=None, help="NT version ('6.4.9841', '10.0.26100'), build, or alias")
    p_cr.add_argument("--library", type=Path, default=DEFAULT_LIBRARY, help="ChimeraVM library root")
    p_cr.add_argument("--edition", type=str, default="auto", help="WIM edition selector: auto, index, or SKU")
    p_cr.add_argument("--express", dest="express", action="store_true", default=True, help="Generate Express Setup media (default)")
    p_cr.add_argument("--no-express", dest="express", action="store_false", help="Skip Express Setup media generation")
    p_cr.add_argument("--username", type=str, default="User", help="Default local administrator username")
    p_cr.add_argument("--password", type=str, default="", help="Default local administrator password (default empty)")
    p_cr.add_argument(
        "--no-auto-logon",
        dest="auto_logon",
        action="store_false",
        default=True,
        help="Disable persistent Auto-Logon after Express Install finishes (uses temporary LogonCount=8 bridge when password is set)",
    )
    p_cr.add_argument("--computer-name", type=str, default=None, help="Guest computer name (<=15 ASCII chars)")
    p_cr.add_argument("--product-key", type=str, default=None, help="Optional user product key override")
    p_cr.add_argument("--timezone", type=str, default=None, help="IANA or Windows timezone (default: macOS host)")
    p_cr.add_argument("--input-locale", type=str, default=None, help="Override InputLocale (e.g. 0409:00000409)")
    p_cr.add_argument("--user-locale", type=str, default=None, help="Override UserLocale (BCP-47)")
    p_cr.add_argument("--system-locale", type=str, default=None, help="Override SystemLocale (BCP-47)")
    p_cr.add_argument("--add-us-keyboard", action="store_true", help="Append US English keyboard (0409:00000409)")
    p_cr.add_argument("--cpu", type=int, default=None, help="vCPU count override")
    p_cr.add_argument("--memory", type=int, default=None, help="MemoryMiB override (x86 strictly < 3584)")
    p_cr.add_argument("--disk-gb", type=int, default=None, help="System disk size in GiB (8..2048)")
    p_cr.add_argument("--chipset", choices=VALID_CHIPSETS, default=None, help="MachineChipset override")
    p_cr.add_argument("--storage", choices=VALID_STORAGE_BUSES, default=None, help="StorageBus override")
    p_cr.add_argument("--network", choices=VALID_NETWORK_ADAPTERS, default=None, help="NetworkAdapter override")
    p_cr.add_argument("--audio", choices=VALID_AUDIO_DEVICES, default=None, help="AudioDevice override")
    p_cr.add_argument("--gpu", choices=VALID_WINDOWS_GPUS, default=None,
                      help="Defaults to neptune for WDDM and vga for older guests. Use vmware-svga for the ChimeraVM UI default.")
    p_cr.add_argument(
        "--vram-mib",
        type=int,
        choices=VALID_VRAM_MIBS,
        default=None,
        help="Neptune WindowsVRAMMiB override (2048, 4096, 8192; 32-bit x86 strictly locked to 2048; <= 8 GB Macs capped at 4096)",
    )
    p_cr.add_argument(
        "--shared-folder-backend",
        choices=VALID_SHARED_FOLDER_BACKENDS,
        default=None,
        help="SharedFolderBackend override (auto, virtiofs, webdav)",
    )
    p_cr.add_argument("--firmware", choices=VALID_FIRMWARE_SOURCES, default=None, help="FirmwareSource override")
    p_cr.add_argument("--tpm", dest="tpm", action="store_true", default=None, help="Force virtual TPM 2.0 enabled (requires UEFI x64 Win8+)")
    p_cr.add_argument("--no-tpm", dest="tpm", action="store_false", help="Disable virtual TPM 2.0 (injects BypassTPMCheck on Win11 Express Setup)")
    p_cr.add_argument("--retina", dest="retina", action="store_true", default=None, help="Force RetinaEnabled=True (overrides era default)")
    p_cr.add_argument("--no-retina", dest="retina", action="store_false", help="Force RetinaEnabled=False (overrides era default)")
    p_cr.add_argument("--driver-dir", type=Path, default=None, help="Optional $WinPEDriver$ directory to inject")
    p_cr.add_argument(
        "--guest-tools",
        type=str,
        default="auto",
        help="Guest Tools mode: auto, nodriver, skip, or path to VirtualAeroGlassTools.iso/dir",
    )
    p_cr.add_argument(
        "--windows-updates",
        choices=VALID_WINDOWS_UPDATES_MODES,
        default="auto",
        help="Official Microsoft updates policy for Express Setup (auto, require, offline, skip)",
    )
    p_cr.add_argument(
        "--updates-cache-dir",
        type=Path,
        default=None,
        help="Override persistent Windows UpdatesCache directory (default: ~/Library/Application Support/ChimeraVM/UpdatesCache)",
    )
    p_cr.add_argument(
        "--updates-seed-dir",
        type=Path,
        default=None,
        help="Optional explicit read-only directory containing verified .msu seed files (or set VAG_WIN7_UPDATES_DIR)",
    )
    p_cr.add_argument(
        "--updates-catalog",
        type=Path,
        default=None,
        help="Override path to windows-updates-catalog.json",
    )
    p_cr.add_argument("--with-harness", action="store_true", help="Enable dev harness flag in post-install")
    p_cr.add_argument("--harness-dir", type=Path, default=None, help="Optional harness directory to bundle")
    p_cr.add_argument("--compact-os", choices=("off", "always"), default="off", help="CompactOS policy on Win10+")
    p_cr.add_argument("--cleanup-dism", action="store_true", help="Run DISM StartComponentCleanup post-install")
    p_cr.add_argument("--no-auto-reboot", action="store_true", help="Do not schedule final reboot in post-install")
    p_cr.add_argument("--extended-l2", action="store_true", help="Enable qcow2 extended_l2=on subclusters")
    p_cr.add_argument("--qemu-img", type=Path, default=None, help="Path to qemu-img binary")
    p_cr.add_argument("--overwrite", action="store_true", help="Replace an existing VM bundle with the same name")
    p_cr.add_argument(
        "--launch",
        action="store_true",
        help="Launch the newly created VM in ChimeraVM (defaults to --background)",
    )
    p_cr.add_argument(
        "--foreground",
        action="store_true",
        help="With --launch, bring the VM window to foreground instead of --background",
    )
    p_cr.add_argument("--app", type=Path, default=None, help="Optional app bundle or executable for --launch")
    p_cr.add_argument("--diag-dir", type=Path, default=None, help="Optional --guest-diagnostics dir for --launch")
    p_cr.add_argument("--json", action="store_true", help="Emit JSON output")
    p_cr.set_defaults(func=cmd_create)

    p_ba = sub.add_parser("batch", help="Scan a directory of Windows ISOs and inspect or batch-create VMs")
    p_ba.add_argument("--iso-dir", type=Path, required=True, help="Directory containing Windows ISOs")
    p_ba.add_argument("--library", type=Path, default=DEFAULT_LIBRARY, help="ChimeraVM library root")
    p_ba.add_argument("--arch", type=str, default="x86,x64", help="Comma-separated target architectures")
    p_ba.add_argument("--guests", type=str, default=None, help="Optional comma-separated guest family filter")
    p_ba.add_argument("--express", dest="express", action="store_true", default=True)
    p_ba.add_argument("--no-express", dest="express", action="store_false")
    p_ba.add_argument("--username", type=str, default="User")
    p_ba.add_argument("--password", type=str, default="")
    p_ba.add_argument("--timezone", type=str, default=None)
    p_ba.add_argument("--add-us-keyboard", action="store_true")
    p_ba.add_argument("--guest-tools", type=str, default="auto")
    p_ba.add_argument("--windows-updates", choices=VALID_WINDOWS_UPDATES_MODES, default="auto")
    p_ba.add_argument("--updates-cache-dir", type=Path, default=None)
    p_ba.add_argument("--updates-seed-dir", type=Path, default=None)
    p_ba.add_argument("--updates-catalog", type=Path, default=None)
    p_ba.add_argument("--with-harness", action="store_true")
    p_ba.add_argument("--harness-dir", type=Path, default=None)
    p_ba.add_argument("--compact-os", choices=("off", "always"), default="off")
    p_ba.add_argument("--extended-l2", action="store_true")
    p_ba.add_argument("--qemu-img", type=Path, default=None)
    p_ba.add_argument("--overwrite", action="store_true")
    p_ba.add_argument("--dry-run", action="store_true", help="Inspect and plan without creating VMs")
    p_ba.add_argument("--json", action="store_true")
    p_ba.set_defaults(func=cmd_batch)

    p_sb = sub.add_parser("seal-base", help="Compact and write-protect (zlib, chmod 444) a VM into Bases/")
    p_sb.add_argument("vm_bundle", type=Path, help="Path to stopped .vintelmac bundle")
    p_sb.add_argument("--base-name", type=str, default=None, help="Output base name (e.g. win7-x64-clean)")
    p_sb.add_argument("--bases-dir", type=Path, default=None, help="Target Bases/ directory")
    p_sb.add_argument("--library", type=Path, default=DEFAULT_LIBRARY, help="Fallback library root")
    p_sb.add_argument(
        "--convert-vm-to-overlay",
        action="store_true",
        help="Replace source VM disk with a relative-path extended_l2 overlay backed by the new base",
    )
    p_sb.add_argument("--qemu-img", type=Path, default=None)
    p_sb.add_argument("--overwrite", action="store_true")
    p_sb.add_argument("--json", action="store_true")
    p_sb.set_defaults(func=cmd_seal_base)

    p_cl = sub.add_parser("clone", help="Create a thin overlay VM from a Golden Base or VM bundle")
    p_cl.add_argument("--base", type=Path, required=True, help="Path to .base.qcow2 or source .vintelmac")
    p_cl.add_argument("--name", type=str, required=True, help="New overlay VM name")
    p_cl.add_argument("--library", type=Path, default=DEFAULT_LIBRARY, help="Target library root")
    p_cl.add_argument("--template-vm", type=Path, default=None, help="Optional .vintelmac for hardware settings")
    p_cl.add_argument("--guest", choices=VALID_GUESTS, default=None, help="Guest family (if base has no sidecar)")
    p_cl.add_argument("--arch", choices=VALID_ARCHES, default=None, help="Guest arch (if base has no sidecar)")
    p_cl.add_argument("--extended-l2", dest="extended_l2", action="store_true", default=True, help="Enable extended_l2=on (default)")
    p_cl.add_argument("--no-extended-l2", dest="extended_l2", action="store_false")
    p_cl.add_argument("--qemu-img", type=Path, default=None)
    p_cl.add_argument("--overwrite", action="store_true")
    p_cl.add_argument("--json", action="store_true")
    p_cl.set_defaults(func=cmd_clone)

    p_ro = sub.add_parser("reset-overlay", help="Reset a backing-chain overlay VM back to its Golden Base")
    p_ro.add_argument("vm_bundle", type=Path, help="Path to overlay .vintelmac bundle")
    p_ro.add_argument("--extended-l2", dest="extended_l2", action="store_true", default=None)
    p_ro.add_argument("--no-extended-l2", dest="extended_l2", action="store_false")
    p_ro.add_argument("--qemu-img", type=Path, default=None)
    p_ro.add_argument("--json", action="store_true")
    p_ro.set_defaults(func=cmd_reset_overlay)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
