#!/usr/bin/env python3
"""Pure-Python PE32/PE32+ import/export/header validator for Windows 7 SP1 RTM compatibility.

Audits compiled Windows guest drivers, services, agent executables, installer,
and probe binaries without external dependencies (no pefile, no dumpbin required),
failing closed on Windows 8+/10+ API dependencies, API-set DLL imports, dynamic
CRT/UCRT/VCRUNTIME imports, disallowed DLLs, wrong PE architecture, or missing
WDDM UMD entry points.

Key defects caught (fail-closed):
  - API-set / extension DLL imports (`api-ms-win-*`, `ext-ms-win-*`), including
    `api-ms-win-core-synch-l1-2-0.dll` (`WaitOnAddress` / `WakeByAddressSingle` /
    `WakeByAddressAll`, exact Issue #24 defect)
  - Dynamic CRT / UCRT / VCRUNTIME / umbrella imports (`vcruntime*`, `ucrtbase*`,
    `msvcp*`, `msvcr*`, `concrt*`, `vccorlib*`, `onecore*`, `mincore*`, `windowsapp*`)
  - Both static (`IMAGE_DIRECTORY_ENTRY_IMPORT`) and delay-load
    (`IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`, v2 RVA and v1 VA formats) imports
  - Curated Win8+/Win10+/KB-only symbols absent from clean Windows 7 SP1 RTM (6.1.7601.17514)
  - DLLs outside each binary role's Windows 7 SP1 RTM inbox allowlist
  - PE SubsystemVersion > 6.1, wrong machine architecture (x64 vs x86), wrong
    driver subsystem, or missing required WDDM UMD exports
  - Unrecognized `.dll`/`.exe`/`.sys` files staged into VirtualAeroGlassTools.iso
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import struct
import sys
from typing import Any

# PE constants
IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_AMD64 = 0x8664

PE32_MAGIC = 0x010B
PE32PLUS_MAGIC = 0x020B

IMAGE_SUBSYSTEM_NATIVE = 1
IMAGE_SUBSYSTEM_WINDOWS_GUI = 2
IMAGE_SUBSYSTEM_WINDOWS_CUI = 3

DIR_EXPORT = 0
DIR_IMPORT = 1
DIR_DELAY_IMPORT = 13

MAX_VISTA_SUBSYSTEM_VERSION = (6, 0)
MAX_VISTA_OS_VERSION = (6, 0)
MAX_WIN7_SUBSYSTEM_VERSION = (6, 1)
MAX_WIN7_OS_VERSION = (6, 1)
MAX_WIN8_SUBSYSTEM_VERSION = (6, 2)
MAX_WIN8_OS_VERSION = (6, 2)
MAX_MODERN_SUBSYSTEM_VERSION = (10, 0)
MAX_MODERN_OS_VERSION = (10, 0)
MAX_XP_SUBSYSTEM_VERSION = (5, 1)
MAX_XP_OS_VERSION = (5, 1)
MAX_CSTR_BYTES = 4096
MAX_IMPORT_DESCRIPTORS = 4096
MAX_THUNKS_PER_DLL = 65536
MAX_EXPORT_NAMES = 65536

# DLL prefixes that MUST NEVER appear in regular or delay-load imports of clean Win7 SP1 binaries.
FORBIDDEN_DLL_PREFIXES: tuple[str, ...] = (
    'api-ms-win-',
    'ext-ms-win-',
    'vcruntime',
    'ucrtbase',
    'msvcp',
    'msvcr',
    'concrt',
    'vccorlib',
    'onecore',
    'mincore',
    'windowsapp',
)

# Curated Win8+/Win10+/KB-only APIs verified absent from clean Windows 7 SP1 RTM (6.1.7601.17514).
# Stored lowercase for case-insensitive matching.
FORBIDDEN_WIN8PLUS_SYMBOLS: frozenset[str] = frozenset(s.lower() for s in (
    # Win8+ synchronization / futex (Issue #24)
    'WaitOnAddress',
    'WakeByAddressSingle',
    'WakeByAddressAll',
    # Win8+/Win10+ time, thread, process, mitigation & AppContainer APIs
    'GetSystemTimePreciseAsFileTime',
    'GetCurrentThreadStackLimits',
    'SetThreadDescription',
    'GetThreadDescription',
    'SetProcessMitigationPolicy',
    'GetProcessMitigationPolicy',
    'SetThreadInformation',
    'GetThreadInformation',
    'SetProcessInformation',
    'GetProcessInformation',
    'GetCurrentPackageFullName',
    'GetCurrentPackageFamilyName',
    'AppPolicyGetProcessTerminationMethod',
    'AppPolicyGetThreadInitializationType',
    # Win8+/Win8.1+/Win10+ virtual memory APIs
    'DiscardVirtualMemory',
    'OfferVirtualMemory',
    'ReclaimVirtualMemory',
    'PrefetchVirtualMemory',
    'VirtualAlloc2',
    'VirtualAllocFromApp',
    'VirtualProtectFromApp',
    'MapViewOfFile3',
    'MapViewOfFileFromApp',
    'CreateFileMapping2',
    'CreateFileMappingFromApp',
    'OpenFileMappingFromApp',
    'UnmapViewOfFileEx',
    # Win8+ / KB2533623 file & DLL search-path APIs (absent from clean Win7 SP1 RTM)
    'CreateFile2',
    'CopyFile2',
    'AddDllDirectory',
    'RemoveDllDirectory',
    'SetDefaultDllDirectories',
    'LoadPackagedLibrary',
    # Win8.1+/Win10+ DPI awareness APIs
    'GetDpiForWindow',
    'GetDpiForSystem',
    'GetDpiForMonitor',
    'SetProcessDpiAwareness',
    'SetProcessDpiAwarenessContext',
    'GetAwarenessFromDpiAwarenessContext',
    'AreDpiAwarenessContextsEqual',
    'EnableNonClientDpiScaling',
    'AdjustWindowRectExForDpi',
    'SystemParametersInfoForDpi',
    'GetSystemMetricsForDpi',
    # Win8+ PnP device notification APIs (absent from clean Win7 SP1 cfgmgr32.dll)
    'CM_Register_Notification',
    'CM_Unregister_Notification',
    # Win8+/Win10+ kernel-mode exports (absent from Win7 SP1 ntoskrnl.exe)
    'ExAllocatePool2',
    'ExAllocatePool3',
    'ExAllocatePoolZero',
    'ExAllocatePoolUninitialized',
    'ExFreePool2',
    'ExAllocateTimer',
    'ExSetTimer',
    'ExCancelTimer',
    'ExDeleteTimer',
    'MmMapIoSpaceEx',
    'MmAllocateContiguousNodeMemory',
    'KeQueryUnbiasedInterruptTimePrecise',
    'KeQuerySystemTimePrecise',
    'KeQueryInterruptTimePrecise',
    'KeSetCoalescableTimer',
))

# Win7+ user-mode and kernel-mode symbols absent from clean Windows Vista (NT 6.0.6000/6002).
FORBIDDEN_VISTA_SYMBOLS: frozenset[str] = FORBIDDEN_WIN8PLUS_SYMBOLS | frozenset(s.lower() for s in (
    # Win7+ Connecting and Configuring Displays (CCD) APIs absent from Vista user32.dll
    'SetDisplayConfig',
    'QueryDisplayConfig',
    'GetDisplayConfigBufferSizes',
    'DisplayConfigGetDeviceInfo',
    'DisplayConfigSetDeviceInfo',
    # Win7+ synchronization / PSAPI / processor-group user-mode APIs
    'TryAcquireSRWLockExclusive',
    'TryAcquireSRWLockShared',
    'K32EnumProcesses',
    'K32GetModuleFileNameExW',
    'SetThreadGroupAffinity',
    'GetThreadGroupAffinity',
    'GetActiveProcessorGroupCount',
    'GetActiveProcessorCount',
    # Win7+ kernel-mode exports absent from Vista ntoskrnl.exe
    'KeQueryUnbiasedInterruptTime',
    'KeQueryActiveProcessorCountEx',
    'KeQueryActiveGroupCount',
    'KeSetSystemGroupAffinityThread',
    'KeRevertToUserGroupAffinityThread',
))

# Win8.1+/Win10+ kernel-mode exports absent from Win8.0 (NT 6.2.9200).
FORBIDDEN_WIN8_0_KMD_SYMBOLS: frozenset[str] = frozenset(s.lower() for s in (
    'ExAllocatePool2',
    'ExAllocatePool3',
    'ExAllocatePoolZero',
    'ExAllocatePoolUninitialized',
    'ExFreePool2',
    'ExAllocateTimer',
    'ExSetTimer',
    'ExCancelTimer',
    'ExDeleteTimer',
    'MmMapIoSpaceEx',
    'KeQueryUnbiasedInterruptTimePrecise',
    'KeQuerySystemTimePrecise',
    'KeQueryInterruptTimePrecise',
))

# Win10 2004+ (build 19041+) kernel-mode exports absent from Win10 1507 (build 10240).
FORBIDDEN_MODERN_KMD_SYMBOLS: frozenset[str] = frozenset(s.lower() for s in (
    'ExAllocatePool2',
    'ExAllocatePool3',
    'ExAllocatePoolZero',
    'ExAllocatePoolUninitialized',
    'ExFreePool2',
))

UMD_REQUIRED_EXPORTS: frozenset[str] = frozenset((
    'OpenAdapter',
    'OpenAdapter10',
    'OpenAdapter10_2',
    'OpenAdapter12',
))

VULKAN_ICD_REQUIRED_EXPORTS: frozenset[str] = frozenset((
    'vk_icdGetInstanceProcAddr',
    'vk_icdNegotiateLoaderICDInterfaceVersion',
))

WGL_ICD_REQUIRED_EXPORTS: frozenset[str] = frozenset((
    'DrvCreateContext',
    'DrvCreateLayerContext',
    'DrvDeleteContext',
    'DrvDescribePixelFormat',
    'DrvSetContext',
    'DrvSwapBuffers',
    'DrvValidateVersion',
))

VULKAN_LOADER_REQUIRED_EXPORTS: frozenset[str] = frozenset((
    'vkCreateInstance',
    'vkGetInstanceProcAddr',
    'vkEnumerateInstanceExtensionProperties',
))

DXIL_REQUIRED_EXPORTS: frozenset[str] = frozenset((
    'DxcCreateInstance',
))


@dataclass(frozen=True)
class RoleSpec:
    name: str
    allowed_dlls: frozenset[str]
    default_arch: str | None = None
    allowed_subsystems: frozenset[int] = frozenset((IMAGE_SUBSYSTEM_WINDOWS_GUI, IMAGE_SUBSYSTEM_WINDOWS_CUI))
    required_exports: frozenset[str] = frozenset()
    max_subsys_version: tuple[int, int] = MAX_WIN7_SUBSYSTEM_VERSION
    max_os_version: tuple[int, int] = MAX_WIN7_OS_VERSION
    forbidden_symbols: frozenset[str] = FORBIDDEN_WIN8PLUS_SYMBOLS
    target_label: str = 'Windows 7 SP1'
    strict_os_version_always: bool = False
    require_nonzero_checksum: bool = False
    forbid_decorated_imports: bool = False
    require_nonempty_imports: bool = False
    allow_win10_apisets: bool = False


ROLE_SPECS: dict[str, RoleSpec] = {
    'neptune_umd': RoleSpec(
        name='neptune_umd',
        default_arch='x64',
        allowed_dlls=frozenset(('kernel32.dll', 'user32.dll', 'gdi32.dll')),
        required_exports=UMD_REQUIRED_EXPORTS,
    ),
    'neptune_umd_x86': RoleSpec(
        name='neptune_umd_x86',
        default_arch='x86',
        allowed_dlls=frozenset(('kernel32.dll', 'user32.dll', 'gdi32.dll')),
        required_exports=UMD_REQUIRED_EXPORTS,
    ),
    'neptune_umd_vista': RoleSpec(
        name='neptune_umd_vista',
        default_arch='x64',
        allowed_dlls=frozenset(('kernel32.dll', 'user32.dll', 'gdi32.dll')),
        required_exports=UMD_REQUIRED_EXPORTS,
        max_subsys_version=MAX_VISTA_SUBSYSTEM_VERSION,
        max_os_version=MAX_VISTA_OS_VERSION,
        forbidden_symbols=FORBIDDEN_VISTA_SYMBOLS,
        target_label='Windows Vista SP2 (WDDM 1.0)',
        strict_os_version_always=True,
    ),
    'neptune_umd_vista_x86': RoleSpec(
        name='neptune_umd_vista_x86',
        default_arch='x86',
        allowed_dlls=frozenset(('kernel32.dll', 'user32.dll', 'gdi32.dll')),
        required_exports=UMD_REQUIRED_EXPORTS,
        max_subsys_version=MAX_VISTA_SUBSYSTEM_VERSION,
        max_os_version=MAX_VISTA_OS_VERSION,
        forbidden_symbols=FORBIDDEN_VISTA_SYMBOLS,
        target_label='Windows Vista SP2 (WDDM 1.0)',
        strict_os_version_always=True,
    ),
    'viogpu3d_vista_sys': RoleSpec(
        name='viogpu3d_vista_sys',
        default_arch=None,
        allowed_dlls=frozenset(('ntoskrnl.exe', 'hal.dll')),
        allowed_subsystems=frozenset((IMAGE_SUBSYSTEM_NATIVE,)),
        max_subsys_version=MAX_VISTA_SUBSYSTEM_VERSION,
        max_os_version=MAX_VISTA_OS_VERSION,
        forbidden_symbols=FORBIDDEN_VISTA_SYMBOLS,
        target_label='Windows Vista SP2 (WDDM 1.0)',
        strict_os_version_always=True,
        require_nonzero_checksum=True,
        require_nonempty_imports=True,
    ),
    'viogpuap_vista': RoleSpec(
        name='viogpuap_vista',
        default_arch=None,
        allowed_dlls=frozenset(('kernel32.dll', 'user32.dll', 'gdi32.dll')),
        max_subsys_version=MAX_VISTA_SUBSYSTEM_VERSION,
        max_os_version=MAX_VISTA_OS_VERSION,
        forbidden_symbols=FORBIDDEN_VISTA_SYMBOLS,
        target_label='Windows Vista SP2',
        strict_os_version_always=True,
    ),
    'vgpusrv_vista': RoleSpec(
        name='vgpusrv_vista',
        default_arch=None,
        allowed_dlls=frozenset(('kernel32.dll', 'advapi32.dll', 'userenv.dll', 'wtsapi32.dll')),
        max_subsys_version=MAX_VISTA_SUBSYSTEM_VERSION,
        max_os_version=MAX_VISTA_OS_VERSION,
        forbidden_symbols=FORBIDDEN_VISTA_SYMBOLS,
        target_label='Windows Vista SP2',
        strict_os_version_always=True,
    ),
    'viogpu3d_sys': RoleSpec(
        name='viogpu3d_sys',
        default_arch=None,
        allowed_dlls=frozenset(('ntoskrnl.exe', 'hal.dll')),
        allowed_subsystems=frozenset((IMAGE_SUBSYSTEM_NATIVE,)),
    ),
    'viogpu3d_win8_sys': RoleSpec(
        name='viogpu3d_win8_sys',
        default_arch=None,
        allowed_dlls=frozenset(('ntoskrnl.exe', 'hal.dll')),
        allowed_subsystems=frozenset((IMAGE_SUBSYSTEM_NATIVE,)),
        max_subsys_version=MAX_WIN8_SUBSYSTEM_VERSION,
        max_os_version=MAX_WIN8_OS_VERSION,
        forbidden_symbols=FORBIDDEN_WIN8_0_KMD_SYMBOLS,
        target_label='Windows 8.0/8.1 (WDDM 1.2/1.3)',
        strict_os_version_always=True,
    ),
    'viogpu3d_modern_sys': RoleSpec(
        name='viogpu3d_modern_sys',
        default_arch=None,
        allowed_dlls=frozenset(('ntoskrnl.exe', 'hal.dll')),
        allowed_subsystems=frozenset((IMAGE_SUBSYSTEM_NATIVE,)),
        max_subsys_version=MAX_MODERN_SUBSYSTEM_VERSION,
        max_os_version=MAX_MODERN_OS_VERSION,
        forbidden_symbols=FORBIDDEN_MODERN_KMD_SYMBOLS,
        target_label='Windows 10+ (WDDM 2.x)',
        strict_os_version_always=True,
    ),
    'vagvbe_xp_sys': RoleSpec(
        name='vagvbe_xp_sys',
        default_arch='x86',
        allowed_dlls=frozenset(('videoprt.sys',)),
        allowed_subsystems=frozenset((IMAGE_SUBSYSTEM_NATIVE,)),
        max_subsys_version=MAX_XP_SUBSYSTEM_VERSION,
        max_os_version=MAX_XP_OS_VERSION,
        forbidden_symbols=FORBIDDEN_WIN8PLUS_SYMBOLS,
        target_label='Windows XP SP3 (XDDM)',
        strict_os_version_always=True,
        require_nonzero_checksum=True,
        forbid_decorated_imports=True,
        require_nonempty_imports=True,
    ),
    'viogpuap': RoleSpec(
        name='viogpuap',
        default_arch=None,
        allowed_dlls=frozenset(('kernel32.dll', 'user32.dll', 'gdi32.dll')),
    ),
    'vgpusrv': RoleSpec(
        name='vgpusrv',
        default_arch=None,
        allowed_dlls=frozenset(('kernel32.dll', 'advapi32.dll', 'userenv.dll', 'wtsapi32.dll')),
    ),
    'vag_agent': RoleSpec(
        name='vag_agent',
        default_arch=None,
        allowed_dlls=frozenset((
            'kernel32.dll',
            'user32.dll',
            'gdi32.dll',
            'gdiplus.dll',
            'shell32.dll',
            'advapi32.dll',
            'iphlpapi.dll',
            'ws2_32.dll',
            'winhttp.dll',
            'mpr.dll',
            'ole32.dll',
            'shlwapi.dll',
            'crypt32.dll',
            'version.dll',
        )),
    ),
    'setup': RoleSpec(
        name='setup',
        default_arch='x86',
        allowed_dlls=frozenset((
            'kernel32.dll',
            'user32.dll',
            'gdi32.dll',
            'comctl32.dll',
            'shell32.dll',
            'advapi32.dll',
            'ole32.dll',
            'oleaut32.dll',
            'crypt32.dll',
            'version.dll',
            'shlwapi.dll',
            'setupapi.dll',
            'cfgmgr32.dll',
        )),
    ),
    'd3dprobe': RoleSpec(
        name='d3dprobe',
        default_arch='x64',
        allowed_dlls=frozenset(('kernel32.dll', 'user32.dll', 'gdi32.dll', 'advapi32.dll', 'ole32.dll')),
    ),
    'vag_dxtest': RoleSpec(
        name='vag_dxtest',
        default_arch=None,
        allowed_dlls=frozenset(('kernel32.dll', 'user32.dll', 'gdi32.dll', 'advapi32.dll', 'ole32.dll')),
    ),
    'viofs_sys': RoleSpec(
        name='viofs_sys',
        default_arch=None,
        allowed_dlls=frozenset(('ntoskrnl.exe', 'hal.dll', 'wdfldr.sys', 'wmilib.sys')),
        allowed_subsystems=frozenset((IMAGE_SUBSYSTEM_NATIVE,)),
        max_subsys_version=MAX_WIN7_SUBSYSTEM_VERSION,
        max_os_version=MAX_WIN7_OS_VERSION,
        forbidden_symbols=FORBIDDEN_WIN8PLUS_SYMBOLS,
        target_label='Windows 7 SP1 (KMDF 1.9)',
        strict_os_version_always=True,
        require_nonzero_checksum=True,
        require_nonempty_imports=True,
    ),
    'virtiofs_svc_x64': RoleSpec(
        name='virtiofs_svc_x64',
        default_arch='x64',
        allowed_dlls=frozenset((
            'kernel32.dll',
            'advapi32.dll',
            'user32.dll',
            'shell32.dll',
            'setupapi.dll',
            'netapi32.dll',
            'wtsapi32.dll',
            'winfsp-x64.dll',
        )),
        allowed_subsystems=frozenset((IMAGE_SUBSYSTEM_WINDOWS_CUI,)),
        strict_os_version_always=True,
    ),
    'virtiofs_svc_x86': RoleSpec(
        name='virtiofs_svc_x86',
        default_arch='x86',
        allowed_dlls=frozenset((
            'kernel32.dll',
            'advapi32.dll',
            'user32.dll',
            'shell32.dll',
            'setupapi.dll',
            'netapi32.dll',
            'wtsapi32.dll',
            'winfsp-x86.dll',
        )),
        allowed_subsystems=frozenset((IMAGE_SUBSYSTEM_WINDOWS_CUI,)),
        strict_os_version_always=True,
    ),
    'vulkan_virtio': RoleSpec(
        name='vulkan_virtio',
        default_arch='x64',
        allowed_dlls=frozenset((
            'kernel32.dll',
            'user32.dll',
            'gdi32.dll',
            'advapi32.dll',
            'ole32.dll',
            'shell32.dll',
            'ws2_32.dll',
            'shlwapi.dll',
        )),
        required_exports=VULKAN_ICD_REQUIRED_EXPORTS,
    ),
    'vulkan_virtio_x86': RoleSpec(
        name='vulkan_virtio_x86',
        default_arch='x86',
        allowed_dlls=frozenset((
            'kernel32.dll',
            'user32.dll',
            'gdi32.dll',
            'advapi32.dll',
            'ole32.dll',
            'shell32.dll',
            'ws2_32.dll',
            'shlwapi.dll',
        )),
        required_exports=VULKAN_ICD_REQUIRED_EXPORTS,
    ),
    'libgallium_wgl': RoleSpec(
        name='libgallium_wgl',
        default_arch='x64',
        allowed_dlls=frozenset((
            'kernel32.dll',
            'user32.dll',
            'gdi32.dll',
            'advapi32.dll',
            'ole32.dll',
            'shell32.dll',
            'ws2_32.dll',
            'shlwapi.dll',
            'version.dll',
        )),
        required_exports=WGL_ICD_REQUIRED_EXPORTS,
    ),
    'libgallium_wgl_x86': RoleSpec(
        name='libgallium_wgl_x86',
        default_arch='x86',
        allowed_dlls=frozenset((
            'kernel32.dll',
            'user32.dll',
            'gdi32.dll',
            'advapi32.dll',
            'ole32.dll',
            'shell32.dll',
            'ws2_32.dll',
            'shlwapi.dll',
            'version.dll',
        )),
        required_exports=WGL_ICD_REQUIRED_EXPORTS,
    ),
    'vulkan_loader': RoleSpec(
        name='vulkan_loader',
        default_arch='x64',
        allowed_dlls=frozenset((
            'kernel32.dll',
            'user32.dll',
            'gdi32.dll',
            'advapi32.dll',
            'cfgmgr32.dll',
            'setupapi.dll',
            'shlwapi.dll',
            'ntdll.dll',
        )),
        required_exports=VULKAN_LOADER_REQUIRED_EXPORTS,
    ),
    'vulkan_loader_x86': RoleSpec(
        name='vulkan_loader_x86',
        default_arch='x86',
        allowed_dlls=frozenset((
            'kernel32.dll',
            'user32.dll',
            'gdi32.dll',
            'advapi32.dll',
            'cfgmgr32.dll',
            'setupapi.dll',
            'shlwapi.dll',
            'ntdll.dll',
        )),
        required_exports=VULKAN_LOADER_REQUIRED_EXPORTS,
    ),
    'dxil_win10': RoleSpec(
        name='dxil_win10',
        default_arch='x64',
        allowed_dlls=frozenset(('kernel32.dll', 'ntdll.dll', 'ole32.dll', 'oleaut32.dll', 'advapi32.dll', 'rpcrt4.dll')),
        required_exports=DXIL_REQUIRED_EXPORTS,
        max_subsys_version=MAX_MODERN_SUBSYSTEM_VERSION,
        max_os_version=MAX_MODERN_OS_VERSION,
        forbidden_symbols=frozenset(),
        target_label='Windows 10+ (DXIL Validator)',
        allow_win10_apisets=True,
    ),
    'dxil_win10_x86': RoleSpec(
        name='dxil_win10_x86',
        default_arch='x86',
        allowed_dlls=frozenset(('kernel32.dll', 'ntdll.dll', 'ole32.dll', 'oleaut32.dll', 'advapi32.dll', 'rpcrt4.dll')),
        required_exports=DXIL_REQUIRED_EXPORTS,
        max_subsys_version=MAX_MODERN_SUBSYSTEM_VERSION,
        max_os_version=MAX_MODERN_OS_VERSION,
        forbidden_symbols=frozenset(),
        target_label='Windows 10+ (DXIL Validator)',
        allow_win10_apisets=True,
    ),
}

# Expected relative POSIX paths (lowercased) inside VirtualAeroGlassTools.iso staging dir.
ISO_STAGING_PE_MAP: dict[str, tuple[str, str]] = {
    'setup.exe': ('setup', 'x86'),
    'agent/vag-agent.exe': ('vag_agent', 'x64'),
    'agent/vag-agent-x86.exe': ('vag_agent', 'x86'),
    'drivers/viogpu3d/neptune_umd.dll': ('neptune_umd', 'x64'),
    'drivers/viogpu3d/neptune_umd_x86.dll': ('neptune_umd_x86', 'x86'),
    'drivers/viogpu3d/vulkan_virtio.dll': ('vulkan_virtio', 'x64'),
    'drivers/viogpu3d/vulkan_virtio_x86.dll': ('vulkan_virtio_x86', 'x86'),
    'drivers/viogpu3d/libgallium_wgl.dll': ('libgallium_wgl', 'x64'),
    'drivers/viogpu3d/libgallium_wgl_x86.dll': ('libgallium_wgl_x86', 'x86'),
    'drivers/viogpu3d/viogpu3d.sys': ('viogpu3d_sys', 'x64'),
    'drivers/viogpu3d/vgpusrv.exe': ('vgpusrv', 'x64'),
    'drivers/viogpu3d/viogpuap.exe': ('viogpuap', 'x64'),
    'drivers/viogpu3d-x86/neptune_umd.dll': ('neptune_umd_x86', 'x86'),
    'drivers/viogpu3d-x86/vulkan_virtio.dll': ('vulkan_virtio_x86', 'x86'),
    'drivers/viogpu3d-x86/libgallium_wgl.dll': ('libgallium_wgl_x86', 'x86'),
    'drivers/viogpu3d-x86/viogpu3d.sys': ('viogpu3d_sys', 'x86'),
    'drivers/viogpu3d-x86/vgpusrv.exe': ('vgpusrv', 'x86'),
    'drivers/viogpu3d-x86/viogpuap.exe': ('viogpuap', 'x86'),
    # Vista / Server 2008 WDDM 1.0 track (strict NT 6.0)
    'drivers/vista-x64/neptune_umd.dll': ('neptune_umd_vista', 'x64'),
    'drivers/vista-x64/neptune_umd_x86.dll': ('neptune_umd_vista_x86', 'x86'),
    'drivers/vista-x64/viogpu3d.sys': ('viogpu3d_vista_sys', 'x64'),
    'drivers/vista-x64/vgpusrv.exe': ('vgpusrv_vista', 'x64'),
    'drivers/vista-x64/viogpuap.exe': ('viogpuap_vista', 'x64'),
    'drivers/vista-x86/neptune_umd.dll': ('neptune_umd_vista_x86', 'x86'),
    'drivers/vista-x86/viogpu3d.sys': ('viogpu3d_vista_sys', 'x86'),
    'drivers/vista-x86/vgpusrv.exe': ('vgpusrv_vista', 'x86'),
    'drivers/vista-x86/viogpuap.exe': ('viogpuap_vista', 'x86'),
    # Win8.0/8.1 WDDM 1.2/1.3 track
    'drivers/wddm-win8-x64/neptune_umd.dll': ('neptune_umd', 'x64'),
    'drivers/wddm-win8-x64/neptune_umd_x86.dll': ('neptune_umd_x86', 'x86'),
    'drivers/wddm-win8-x64/vulkan_virtio.dll': ('vulkan_virtio', 'x64'),
    'drivers/wddm-win8-x64/vulkan_virtio_x86.dll': ('vulkan_virtio_x86', 'x86'),
    'drivers/wddm-win8-x64/libgallium_wgl.dll': ('libgallium_wgl', 'x64'),
    'drivers/wddm-win8-x64/libgallium_wgl_x86.dll': ('libgallium_wgl_x86', 'x86'),
    'drivers/wddm-win8-x64/viogpu3d.sys': ('viogpu3d_win8_sys', 'x64'),
    'drivers/wddm-win8-x64/vgpusrv.exe': ('vgpusrv', 'x64'),
    'drivers/wddm-win8-x64/viogpuap.exe': ('viogpuap', 'x64'),
    'drivers/wddm-win8-x86/neptune_umd.dll': ('neptune_umd_x86', 'x86'),
    'drivers/wddm-win8-x86/vulkan_virtio.dll': ('vulkan_virtio_x86', 'x86'),
    'drivers/wddm-win8-x86/libgallium_wgl.dll': ('libgallium_wgl_x86', 'x86'),
    'drivers/wddm-win8-x86/viogpu3d.sys': ('viogpu3d_win8_sys', 'x86'),
    'drivers/wddm-win8-x86/vgpusrv.exe': ('vgpusrv', 'x86'),
    'drivers/wddm-win8-x86/viogpuap.exe': ('viogpuap', 'x86'),
    # Modern Win10+ WDDM 2.0/2.2 track
    'drivers/wddm-modern-x64/neptune_umd.dll': ('neptune_umd', 'x64'),
    'drivers/wddm-modern-x64/neptune_umd_x86.dll': ('neptune_umd_x86', 'x86'),
    'drivers/wddm-modern-x64/vulkan_virtio.dll': ('vulkan_virtio', 'x64'),
    'drivers/wddm-modern-x64/vulkan_virtio_x86.dll': ('vulkan_virtio_x86', 'x86'),
    'drivers/wddm-modern-x64/libgallium_wgl.dll': ('libgallium_wgl', 'x64'),
    'drivers/wddm-modern-x64/libgallium_wgl_x86.dll': ('libgallium_wgl_x86', 'x86'),
    'drivers/wddm-modern-x64/dxil.dll': ('dxil_win10', 'x64'),
    'drivers/wddm-modern-x64/dxil_x86.dll': ('dxil_win10_x86', 'x86'),
    'drivers/wddm-modern-x64/viogpu3d.sys': ('viogpu3d_modern_sys', 'x64'),
    'drivers/wddm-modern-x64/vgpusrv.exe': ('vgpusrv', 'x64'),
    'drivers/wddm-modern-x64/viogpuap.exe': ('viogpuap', 'x64'),
    'drivers/wddm-modern-x86/neptune_umd.dll': ('neptune_umd_x86', 'x86'),
    'drivers/wddm-modern-x86/vulkan_virtio.dll': ('vulkan_virtio_x86', 'x86'),
    'drivers/wddm-modern-x86/libgallium_wgl.dll': ('libgallium_wgl_x86', 'x86'),
    'drivers/wddm-modern-x86/dxil.dll': ('dxil_win10_x86', 'x86'),
    'drivers/wddm-modern-x86/viogpu3d.sys': ('viogpu3d_modern_sys', 'x86'),
    'drivers/wddm-modern-x86/vgpusrv.exe': ('vgpusrv', 'x86'),
    'drivers/wddm-modern-x86/viogpuap.exe': ('viogpuap', 'x86'),
    # Bundled Khronos Vulkan Loader (Win7 SP1+ x64 & x86)
    'redist/vulkan/x64/vulkan-1.dll': ('vulkan_loader', 'x64'),
    'redist/vulkan/x86/vulkan-1.dll': ('vulkan_loader_x86', 'x86'),
    # Windows XP SP3 x86 2D XDDM miniport track
    'drivers/xp-x86/vagvbe.sys': ('vagvbe_xp_sys', 'x86'),
    # VirtIO-FS kernel driver (KMDF 1.9, Win7 SP1 & Modern Win8-11) & user-mode service
    'drivers/viofs-win7-x64/viofs.sys': ('viofs_sys', 'x64'),
    'drivers/viofs-win7-x86/viofs.sys': ('viofs_sys', 'x86'),
    'drivers/viofs-modern-x64/viofs.sys': ('viofs_sys', 'x64'),
    'drivers/viofs-modern-x86/viofs.sys': ('viofs_sys', 'x86'),
    'tools/virtiofs-x64/virtiofs.exe': ('virtiofs_svc_x64', 'x64'),
    'tools/virtiofs-x86/virtiofs.exe': ('virtiofs_svc_x86', 'x86'),
    # Optional diagnostic probes if ever staged alongside Guest Tools
    'probe/d3dprobe.exe': ('d3dprobe', 'x64'),
    'probe/d3dprobe_x86.exe': ('d3dprobe', 'x86'),
}

PE_SUFFIXES: frozenset[str] = frozenset(('.dll', '.exe', '.sys'))


class Win7PEValidationError(ValueError):
    """Raised when a PE binary or ISO staging directory fails Windows 7 SP1 validation."""


@dataclass(frozen=True)
class _Section:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_ptr: int


@dataclass(frozen=True)
class ParsedPE:
    arch: str
    is_pe32_plus: bool
    image_base: int
    subsystem: int
    major_subsys: int
    minor_subsys: int
    major_os: int
    minor_os: int
    imports: dict[str, list[str]]
    delay_imports: dict[str, list[str]]
    exports: list[str]
    checksum: int = 0


def _rva_to_offset(rva: int, sections: list[_Section], data_len: int) -> int | None:
    if rva < 0:
        return None
    for sec in sections:
        span = max(sec.virtual_size, sec.raw_size)
        if sec.virtual_address <= rva < sec.virtual_address + span:
            delta = rva - sec.virtual_address
            if delta >= sec.raw_size:
                return None
            off = sec.raw_ptr + delta
            if off < 0 or off >= data_len:
                return None
            return off
    return None


def _read_cstr(data: bytes, offset: int | None, context: str) -> str:
    if offset is None or offset < 0 or offset >= len(data):
        raise Win7PEValidationError(f'Unmappable or out-of-bounds string offset for {context}')
    limit = min(len(data), offset + MAX_CSTR_BYTES)
    end = data.find(b'\x00', offset, limit)
    if end == -1:
        raise Win7PEValidationError(f'Unterminated NUL-delimited string for {context} at 0x{offset:x}')
    raw = data[offset:end]
    try:
        text = raw.decode('ascii')
    except UnicodeDecodeError as exc:
        raise Win7PEValidationError(f'Non-ASCII string in {context} at 0x{offset:x}') from exc
    if not text:
        raise Win7PEValidationError(f'Empty string in {context} at 0x{offset:x}')
    return text


def _va_to_rva(va: int, image_base: int, context: str) -> int:
    if va < image_base:
        raise Win7PEValidationError(
            f'Invalid VA 0x{va:x} < ImageBase 0x{image_base:x} in {context}'
        )
    return va - image_base


def _parse_thunk_table(
    data: bytes,
    sections: list[_Section],
    thunk_rva: int,
    *,
    is_pe32_plus: bool,
    image_base: int,
    va_entries: bool,
    context: str,
) -> list[str]:
    thunk_off = _rva_to_offset(thunk_rva, sections, len(data))
    if thunk_off is None:
        raise Win7PEValidationError(f'Unmappable thunk table RVA 0x{thunk_rva:x} in {context}')

    step = 8 if is_pe32_plus else 4
    fmt = '<Q' if is_pe32_plus else '<I'
    ord_flag = (1 << 63) if is_pe32_plus else (1 << 31)

    symbols: list[str] = []
    for idx in range(MAX_THUNKS_PER_DLL):
        pos = thunk_off + idx * step
        if pos + step > len(data):
            raise Win7PEValidationError(f'Truncated import thunk table in {context}')
        val = struct.unpack_from(fmt, data, pos)[0]
        if val == 0:
            return symbols
        if val & ord_flag:
            symbols.append(f'Ordinal#{val & 0xFFFF}')
        else:
            name_struct_rva = _va_to_rva(val, image_base, f'{context} thunk[{idx}]') if va_entries else val
            hn_off = _rva_to_offset(name_struct_rva, sections, len(data))
            if hn_off is None or hn_off + 2 >= len(data):
                raise Win7PEValidationError(
                    f'Unmappable IMAGE_IMPORT_BY_NAME RVA 0x{name_struct_rva:x} in {context}'
                )
            sym = _read_cstr(data, hn_off + 2, f'{context} symbol[{idx}]')
            symbols.append(sym)
    raise Win7PEValidationError(f'Import thunk table exceeded {MAX_THUNKS_PER_DLL} entries in {context}')


def _parse_regular_imports(
    data: bytes,
    sections: list[_Section],
    imp_rva: int,
    *,
    is_pe32_plus: bool,
    image_base: int,
) -> dict[str, list[str]]:
    imp_off = _rva_to_offset(imp_rva, sections, len(data))
    if imp_off is None:
        raise Win7PEValidationError(f'Unmappable import directory RVA 0x{imp_rva:x}')

    imports: dict[str, list[str]] = {}
    for idx in range(MAX_IMPORT_DESCRIPTORS):
        pos = imp_off + idx * 20
        if pos + 20 > len(data):
            raise Win7PEValidationError('Truncated IMAGE_IMPORT_DESCRIPTOR table')
        orig_first, _ts, _fwd, name_rva, first_thunk = struct.unpack_from('<IIIII', data, pos)
        if orig_first == 0 and name_rva == 0 and first_thunk == 0:
            return imports
        if name_rva == 0:
            raise Win7PEValidationError(f'Import descriptor #{idx} has zero Name RVA')
        dll_name = _read_cstr(data, _rva_to_offset(name_rva, sections, len(data)), f'import DLL[{idx}]')
        thunk_rva = orig_first if orig_first != 0 else first_thunk
        if thunk_rva == 0:
            raise Win7PEValidationError(f'Import descriptor for {dll_name} has zero INT and IAT RVAs')
        syms = _parse_thunk_table(
            data,
            sections,
            thunk_rva,
            is_pe32_plus=is_pe32_plus,
            image_base=image_base,
            va_entries=False,
            context=f'import {dll_name}',
        )
        imports.setdefault(dll_name, []).extend(syms)
    raise Win7PEValidationError(f'Import directory exceeded {MAX_IMPORT_DESCRIPTORS} descriptors')


def _parse_delay_imports(
    data: bytes,
    sections: list[_Section],
    delay_rva: int,
    *,
    is_pe32_plus: bool,
    image_base: int,
) -> dict[str, list[str]]:
    dimp_off = _rva_to_offset(delay_rva, sections, len(data))
    if dimp_off is None:
        raise Win7PEValidationError(f'Unmappable delay-load import directory RVA 0x{delay_rva:x}')

    delay_imports: dict[str, list[str]] = {}
    for idx in range(MAX_IMPORT_DESCRIPTORS):
        pos = dimp_off + idx * 32
        if pos + 32 > len(data):
            raise Win7PEValidationError('Truncated ImgDelayDescr table')
        attrs, name_ptr, _hmod, iat_ptr, int_ptr, _bound, _unload, _ts = struct.unpack_from('<IIIIIIII', data, pos)
        if name_ptr == 0 and int_ptr == 0 and iat_ptr == 0:
            return delay_imports
        is_rva = bool(attrs & 1)
        if name_ptr == 0:
            raise Win7PEValidationError(f'Delay-load descriptor #{idx} has zero DLL name pointer')
        name_rva = name_ptr if is_rva else _va_to_rva(name_ptr, image_base, f'delay-load DLL[{idx}]')
        dll_name = _read_cstr(data, _rva_to_offset(name_rva, sections, len(data)), f'delay-load DLL[{idx}]')

        thunk_ptr = int_ptr if int_ptr != 0 else iat_ptr
        if thunk_ptr == 0:
            raise Win7PEValidationError(f'Delay-load descriptor for {dll_name} has zero INT and IAT pointers')
        thunk_rva = thunk_ptr if is_rva else _va_to_rva(thunk_ptr, image_base, f'delay-load {dll_name} INT')
        syms = _parse_thunk_table(
            data,
            sections,
            thunk_rva,
            is_pe32_plus=is_pe32_plus,
            image_base=image_base,
            va_entries=not is_rva,
            context=f'delay-load {dll_name}',
        )
        delay_imports.setdefault(dll_name, []).extend(syms)
    raise Win7PEValidationError(f'Delay-load import directory exceeded {MAX_IMPORT_DESCRIPTORS} descriptors')


def _parse_exports(data: bytes, sections: list[_Section], exp_rva: int) -> list[str]:
    exp_off = _rva_to_offset(exp_rva, sections, len(data))
    if exp_off is None or exp_off + 40 > len(data):
        raise Win7PEValidationError(f'Unmappable or truncated export directory at RVA 0x{exp_rva:x}')
    num_names = struct.unpack_from('<I', data, exp_off + 24)[0]
    names_rva = struct.unpack_from('<I', data, exp_off + 32)[0]
    if num_names == 0:
        return []
    if num_names > MAX_EXPORT_NAMES:
        raise Win7PEValidationError(f'Export name count {num_names} exceeds sanity limit {MAX_EXPORT_NAMES}')
    names_off = _rva_to_offset(names_rva, sections, len(data))
    if names_off is None or names_off + num_names * 4 > len(data):
        raise Win7PEValidationError(f'Unmappable or truncated export AddressOfNames table at RVA 0x{names_rva:x}')

    exports: list[str] = []
    for idx in range(num_names):
        name_rva = struct.unpack_from('<I', data, names_off + idx * 4)[0]
        exports.append(_read_cstr(data, _rva_to_offset(name_rva, sections, len(data)), f'export[{idx}]'))
    return exports


def parse_pe_bytes(data: bytes) -> ParsedPE:
    """Parse PE32 / PE32+ headers, imports, delay-load imports, and exports."""
    if len(data) < 0x40:
        raise Win7PEValidationError(f'File too small to be a PE image ({len(data)} bytes)')
    if data[:2] != b'MZ':
        raise Win7PEValidationError('Missing MZ DOS header magic')

    e_lfanew = struct.unpack_from('<I', data, 0x3C)[0]
    if e_lfanew < 0x40 or e_lfanew + 24 > len(data):
        raise Win7PEValidationError(f'Invalid or truncated e_lfanew offset 0x{e_lfanew:x}')
    if data[e_lfanew:e_lfanew + 4] != b'PE\x00\x00':
        raise Win7PEValidationError(f'Missing PE signature at offset 0x{e_lfanew:x}')

    coff_off = e_lfanew + 4
    machine, num_sections, _ts, _sym_ptr, _num_syms, opt_size, _chars = struct.unpack_from(
        '<HHIIIHH', data, coff_off
    )
    if machine == IMAGE_FILE_MACHINE_AMD64:
        arch = 'x64'
    elif machine == IMAGE_FILE_MACHINE_I386:
        arch = 'x86'
    else:
        raise Win7PEValidationError(f'Unsupported PE machine architecture: 0x{machine:04x}')

    opt_off = coff_off + 20
    if opt_size < 96 or opt_off + opt_size > len(data):
        raise Win7PEValidationError(f'Invalid or truncated Optional Header (size={opt_size})')

    magic = struct.unpack_from('<H', data, opt_off)[0]
    if magic == PE32PLUS_MAGIC:
        is_pe32_plus = True
        if arch != 'x64':
            raise Win7PEValidationError(f'PE32+ optional header magic mismatches machine {arch}')
        dd_rel_off = 112
        image_base_off = opt_off + 24
    elif magic == PE32_MAGIC:
        is_pe32_plus = False
        if arch != 'x86':
            raise Win7PEValidationError(f'PE32 optional header magic mismatches machine {arch}')
        dd_rel_off = 96
        image_base_off = opt_off + 28
    else:
        raise Win7PEValidationError(f'Unsupported PE Optional Header magic: 0x{magic:04x}')

    if opt_size < dd_rel_off:
        raise Win7PEValidationError(f'Truncated Optional Header ({opt_size} < {dd_rel_off})')

    image_base = struct.unpack_from('<Q' if is_pe32_plus else '<I', data, image_base_off)[0]
    major_os, minor_os, _maj_img, _min_img, major_subsys, minor_subsys = struct.unpack_from(
        '<HHHHHH', data, opt_off + 40
    )
    checksum = struct.unpack_from('<I', data, opt_off + 64)[0]
    subsystem, _dll_chars = struct.unpack_from('<HH', data, opt_off + 68)
    num_rva_and_sizes = struct.unpack_from('<I', data, opt_off + dd_rel_off - 4)[0]

    max_dirs = min(num_rva_and_sizes, (opt_size - dd_rel_off) // 8, 16)
    data_dirs: list[tuple[int, int]] = []
    for idx in range(max_dirs):
        rva, size = struct.unpack_from('<II', data, opt_off + dd_rel_off + idx * 8)
        data_dirs.append((rva, size))

    sec_off = opt_off + opt_size
    if num_sections == 0:
        raise Win7PEValidationError('PE image has zero sections')
    if sec_off + num_sections * 40 > len(data):
        raise Win7PEValidationError(f'Truncated section table ({num_sections} sections)')

    sections: list[_Section] = []
    for idx in range(num_sections):
        so = sec_off + idx * 40
        sec_name = data[so:so + 8].rstrip(b'\x00').decode('ascii', errors='replace')
        vsize, vaddr, rawsize, rawptr = struct.unpack_from('<IIII', data, so + 8)
        sections.append(_Section(sec_name, vsize, vaddr, rawsize, rawptr))

    exports: list[str] = []
    if len(data_dirs) > DIR_EXPORT and data_dirs[DIR_EXPORT][0] != 0:
        exports = _parse_exports(data, sections, data_dirs[DIR_EXPORT][0])

    imports: dict[str, list[str]] = {}
    if len(data_dirs) > DIR_IMPORT and data_dirs[DIR_IMPORT][0] != 0:
        imports = _parse_regular_imports(
            data,
            sections,
            data_dirs[DIR_IMPORT][0],
            is_pe32_plus=is_pe32_plus,
            image_base=image_base,
        )

    delay_imports: dict[str, list[str]] = {}
    if len(data_dirs) > DIR_DELAY_IMPORT and data_dirs[DIR_DELAY_IMPORT][0] != 0:
        delay_imports = _parse_delay_imports(
            data,
            sections,
            data_dirs[DIR_DELAY_IMPORT][0],
            is_pe32_plus=is_pe32_plus,
            image_base=image_base,
        )

    return ParsedPE(
        arch=arch,
        is_pe32_plus=is_pe32_plus,
        image_base=image_base,
        subsystem=subsystem,
        major_subsys=major_subsys,
        minor_subsys=minor_subsys,
        major_os=major_os,
        minor_os=minor_os,
        imports=imports,
        delay_imports=delay_imports,
        exports=exports,
        checksum=checksum,
    )


def _matched_forbidden_prefix(dll_lower: str) -> str | None:
    for prefix in FORBIDDEN_DLL_PREFIXES:
        if dll_lower.startswith(prefix):
            return prefix
    return None


def validate_pe_file(
    path: str | Path,
    *,
    role: str,
    arch: str | None = None,
    strict_os_version: bool = False,
) -> dict[str, Any]:
    """Validate a single PE binary against Windows 7 SP1 RTM rules for the given role."""
    if role not in ROLE_SPECS:
        valid = ', '.join(sorted(ROLE_SPECS))
        raise Win7PEValidationError(f'Unknown PE validation role {role!r} (expected one of: {valid})')

    if arch is not None and arch not in ('x64', 'x86'):
        raise Win7PEValidationError(f'Unsupported expected arch {arch!r} (expected "x64" or "x86")')

    pe_path = Path(path)
    if not pe_path.is_file():
        raise Win7PEValidationError(f'PE file not found: {pe_path}')

    try:
        raw = pe_path.read_bytes()
    except OSError as exc:
        raise Win7PEValidationError(f'Unable to read PE file {pe_path}: {exc}') from exc

    try:
        pe = parse_pe_bytes(raw)
    except Win7PEValidationError as exc:
        raise Win7PEValidationError(f'{pe_path}: {exc}') from exc

    spec = ROLE_SPECS[role]
    expected_arch = arch if arch is not None else spec.default_arch
    violations: list[str] = []
    warnings: list[str] = []

    if expected_arch is not None and pe.arch != expected_arch:
        violations.append(f'architecture mismatch: got {pe.arch}, expected {expected_arch}')

    if pe.subsystem not in spec.allowed_subsystems:
        expected_sub = ', '.join(str(s) for s in sorted(spec.allowed_subsystems))
        violations.append(f'subsystem {pe.subsystem} not allowed for role {role!r} (expected: {expected_sub})')

    if (pe.major_subsys, pe.minor_subsys) > spec.max_subsys_version:
        violations.append(
            f'SubsystemVersion {pe.major_subsys}.{pe.minor_subsys} exceeds {spec.target_label} maximum '
            f'{spec.max_subsys_version[0]}.{spec.max_subsys_version[1]}'
        )

    if (pe.major_os, pe.minor_os) > spec.max_os_version:
        msg = (
            f'OSVersion {pe.major_os}.{pe.minor_os} exceeds {spec.target_label} '
            f'{spec.max_os_version[0]}.{spec.max_os_version[1]} '
            f'(SubsystemVersion is {pe.major_subsys}.{pe.minor_subsys})'
        )
        if strict_os_version or spec.strict_os_version_always:
            violations.append(msg)
        else:
            warnings.append(msg)

    if spec.require_nonzero_checksum and pe.checksum == 0:
        violations.append(
            f'PE checksum is 0 for role {role!r} (link /RELEASE is required for kernel driver loading)'
        )

    if spec.require_nonempty_imports and not pe.imports:
        violations.append(f'empty import table for role {role!r}')

    for table_kind, table in (('import', pe.imports), ('delay-load import', pe.delay_imports)):
        for dll_name, symbols in table.items():
            dll_lower = dll_name.lower()
            if spec.allow_win10_apisets and (
                dll_lower.startswith('api-ms-win-') or
                dll_lower.startswith('ext-ms-win-') or
                dll_lower.startswith('ucrtbase')
            ):
                continue
            bad_prefix = _matched_forbidden_prefix(dll_lower)
            if bad_prefix is not None:
                violations.append(
                    f'forbidden {table_kind} DLL {dll_name!r} (matches forbidden prefix {bad_prefix!r})'
                )
            elif dll_lower not in spec.allowed_dlls:
                violations.append(
                    f'disallowed {table_kind} DLL {dll_name!r} for role {role!r}'
                )

            bad_syms = sorted(
                sym for sym in symbols
                if not sym.startswith('Ordinal#') and sym.lower() in spec.forbidden_symbols
            )
            if bad_syms:
                violations.append(
                    f'forbidden non-{spec.target_label} {table_kind} symbol(s) from {dll_name!r}: '
                    f'{", ".join(bad_syms)}'
                )

            if spec.forbid_decorated_imports:
                decorated = sorted(sym for sym in symbols if '@' in sym)
                if decorated:
                    violations.append(
                        f'decorated @stdcall {table_kind} symbol(s) from {dll_name!r} for role {role!r}: '
                        f'{", ".join(decorated)}'
                    )

    if spec.required_exports:
        export_set = set(pe.exports)
        missing_exports = sorted(spec.required_exports - export_set)
        if missing_exports:
            violations.append(f'missing required export(s): {", ".join(missing_exports)}')

    if violations:
        bullet_list = '\n  - '.join(violations)
        raise Win7PEValidationError(
            f'Win7 SP1 PE validation failed for {pe_path} (role={role}, arch={pe.arch}):\n  - {bullet_list}'
        )

    return {
        'path': str(pe_path),
        'role': role,
        'arch': pe.arch,
        'subsystem': pe.subsystem,
        'subsystem_version': f'{pe.major_subsys}.{pe.minor_subsys}',
        'os_version': f'{pe.major_os}.{pe.minor_os}',
        'imports': pe.imports,
        'delay_imports': pe.delay_imports,
        'exports': pe.exports,
        'warnings': warnings,
    }


def validate_iso_staging_dir(
    stage_dir: str | Path,
    *,
    strict_os_version: bool = False,
) -> list[dict[str, Any]]:
    """Validate every `.dll`, `.exe`, and `.sys` file staged for VirtualAeroGlassTools.iso.

    Fails closed if any staged PE binary has an unrecognized relative path or
    fails Windows 7 SP1 validation. Aggregates all failures before raising.
    """
    root = Path(stage_dir)
    if not root.is_dir():
        raise Win7PEValidationError(f'ISO staging directory not found: {root}')

    pe_files = sorted(
        (p for p in root.rglob('*') if p.is_file() and p.suffix.lower() in PE_SUFFIXES),
        key=lambda p: p.relative_to(root).as_posix().lower(),
    )
    if not pe_files:
        raise Win7PEValidationError(f'No PE binaries (.dll/.exe/.sys) found under staging directory: {root}')

    results: list[dict[str, Any]] = []
    errors: list[str] = []

    for pe_path in pe_files:
        rel_posix = pe_path.relative_to(root).as_posix()
        mapping = ISO_STAGING_PE_MAP.get(rel_posix.lower())
        if mapping is None:
            errors.append(
                f'{rel_posix}: unrecognized PE binary staged for ISO (add explicit role mapping in '
                f'win7_pe_validation.ISO_STAGING_PE_MAP if intentional)'
            )
            continue
        role, expected_arch = mapping
        try:
            res = validate_pe_file(
                pe_path,
                role=role,
                arch=expected_arch,
                strict_os_version=strict_os_version,
            )
            results.append(res)
        except Win7PEValidationError as exc:
            errors.append(str(exc))

    if errors:
        joined = '\n'.join(errors)
        raise Win7PEValidationError(
            f'Win7 SP1 ISO PE validation failed for {len(errors)} of {len(pe_files)} staged PE file(s):\n{joined}'
        )

    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='Validate Windows 7 SP1 RTM PE imports, exports, and headers'
    )
    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument('--file', type=Path, help='Single PE file (.dll/.exe/.sys) to validate')
    target_group.add_argument('--stage-dir', type=Path, help='ISO staging directory containing Guest Tools PEs')
    parser.add_argument(
        '--role',
        choices=sorted(ROLE_SPECS),
        help='Binary role (required with --file)',
    )
    parser.add_argument(
        '--arch',
        choices=('x64', 'x86'),
        default=None,
        help='Expected PE architecture (optional with --file; overrides role default)',
    )
    parser.add_argument(
        '--strict-os-version',
        action='store_true',
        help='Treat PE OSVersion > 6.1 as a hard error instead of a warning',
    )
    parser.add_argument(
        '--json',
        action='store_true',
        dest='as_json',
        help='Emit machine-readable JSON result to stdout on success',
    )
    args = parser.parse_args(argv)

    if args.file is not None:
        if not args.role:
            parser.error('--role is required when using --file')
        try:
            result = validate_pe_file(
                args.file,
                role=args.role,
                arch=args.arch,
                strict_os_version=args.strict_os_version,
            )
        except Win7PEValidationError as exc:
            print(f'FAIL: {exc}', file=sys.stderr)
            return 1

        for warn in result['warnings']:
            print(f'WARN: {result["path"]}: {warn}', file=sys.stderr)
        if args.as_json:
            print(json.dumps(result, indent=2))
        else:
            dll_count = len(result['imports'])
            delay_count = len(result['delay_imports'])
            print(
                f'OK: {result["path"]} role={result["role"]} arch={result["arch"]} '
                f'subsys={result["subsystem_version"]} os={result["os_version"]} '
                f'imports={dll_count} delay_imports={delay_count} exports={len(result["exports"])}'
            )
        return 0

    # --stage-dir mode
    if args.role is not None or args.arch is not None:
        parser.error('--role and --arch cannot be combined with --stage-dir')
    try:
        results = validate_iso_staging_dir(
            args.stage_dir,
            strict_os_version=args.strict_os_version,
        )
    except Win7PEValidationError as exc:
        print(f'FAIL: {exc}', file=sys.stderr)
        return 1

    for res in results:
        for warn in res['warnings']:
            print(f'WARN: {res["path"]}: {warn}', file=sys.stderr)
    if args.as_json:
        print(json.dumps(results, indent=2))
    else:
        print(f'OK: validated {len(results)} staged Win7 SP1 PE binary/binaries in {args.stage_dir}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
