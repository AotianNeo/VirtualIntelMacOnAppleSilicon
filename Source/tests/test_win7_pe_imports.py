#!/usr/bin/env python3
"""Self-contained unit tests for Windows 7 SP1 PE import/export/header validation."""
from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

SCRIPT_DIR = Path(__file__).resolve().parents[1] / 'scripts'
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from win7_pe_validation import (
    DIR_DELAY_IMPORT,
    DIR_EXPORT,
    DIR_IMPORT,
    IMAGE_FILE_MACHINE_AMD64,
    IMAGE_FILE_MACHINE_I386,
    IMAGE_SUBSYSTEM_NATIVE,
    IMAGE_SUBSYSTEM_WINDOWS_CUI,
    IMAGE_SUBSYSTEM_WINDOWS_GUI,
    PE32PLUS_MAGIC,
    PE32_MAGIC,
    Win7PEValidationError,
    main as cli_main,
    parse_pe_bytes,
    validate_iso_staging_dir,
    validate_pe_file,
)


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def build_synthetic_pe(
    *,
    arch: str = 'x64',
    subsystem: int = IMAGE_SUBSYSTEM_WINDOWS_CUI,
    subsystem_version: tuple[int, int] = (6, 1),
    os_version: tuple[int, int] = (6, 1),
    imports: dict[str, list[str | int]] | None = None,
    delay_imports: dict[str, list[str | int]] | None = None,
    delay_import_v1_va: bool = False,
    exports: list[str] | None = None,
    machine_override: int | None = None,
    magic_override: int | None = None,
    checksum: int = 0,
) -> bytes:
    """Build a minimal spec-compliant PE32 or PE32+ image for testing."""
    is64 = arch == 'x64'
    machine = machine_override if machine_override is not None else (
        IMAGE_FILE_MACHINE_AMD64 if is64 else IMAGE_FILE_MACHINE_I386
    )
    magic = magic_override if magic_override is not None else (
        PE32PLUS_MAGIC if is64 else PE32_MAGIC
    )
    image_base = 0x180000000 if is64 else 0x10000000
    if delay_import_v1_va and is64:
        # v1 VA delay-import descriptors store 32-bit addresses.
        image_base = 0x00400000

    rdata_rva = 0x1000
    rdata_raw_ptr = 0x400
    rdata = bytearray()
    data_dirs = [(0, 0)] * 16

    def alloc_bytes(blob: bytes, align: int = 4) -> int:
        pad = _align(len(rdata), align) - len(rdata)
        rdata.extend(b'\x00' * pad)
        rva = rdata_rva + len(rdata)
        rdata.extend(blob)
        return rva

    def alloc_cstr(text: str) -> int:
        return alloc_bytes(text.encode('ascii') + b'\x00', align=1)

    ptr_step = 8 if is64 else 4
    ptr_fmt = '<Q' if is64 else '<I'
    ord_flag = (1 << 63) if is64 else (1 << 31)

    # 1. Build Export Directory (DIR_EXPORT)
    if exports:
        name_rvas = [alloc_cstr(name) for name in exports]
        names_table_rva = alloc_bytes(struct.pack(f'<{len(name_rvas)}I', *name_rvas), align=4)
        exp_dir = struct.pack(
            '<IIHHIIIIIII',
            0,                   # Characteristics
            0,                   # TimeDateStamp
            0,                   # MajorVersion
            0,                   # MinorVersion
            alloc_cstr('test'),  # Name
            1,                   # Base
            len(exports),        # NumberOfFunctions
            len(exports),        # NumberOfNames
            0,                   # AddressOfFunctions
            names_table_rva,     # AddressOfNames
            0,                   # AddressOfNameOrdinals
        )
        exp_rva = alloc_bytes(exp_dir, align=4)
        data_dirs[DIR_EXPORT] = (exp_rva, len(exp_dir))

    # 2. Build Regular Import Directory (DIR_IMPORT)
    if imports:
        descriptors: list[tuple[int, int]] = []
        for dll, syms in imports.items():
            dll_rva = alloc_cstr(dll)
            thunk_vals: list[int] = []
            for sym in syms:
                if isinstance(sym, int):
                    thunk_vals.append(ord_flag | (sym & 0xFFFF))
                else:
                    ibn_rva = alloc_bytes(struct.pack('<H', 0) + sym.encode('ascii') + b'\x00', align=2)
                    thunk_vals.append(ibn_rva)
            thunk_vals.append(0)
            int_bytes = b''.join(struct.pack(ptr_fmt, v) for v in thunk_vals)
            int_rva = alloc_bytes(int_bytes, align=ptr_step)
            descriptors.append((int_rva, dll_rva))

        desc_blob = bytearray()
        for int_rva, dll_rva in descriptors:
            desc_blob.extend(struct.pack('<IIIII', int_rva, 0, 0, dll_rva, int_rva))
        desc_blob.extend(b'\x00' * 20)  # Null terminator descriptor
        imp_rva = alloc_bytes(bytes(desc_blob), align=4)
        data_dirs[DIR_IMPORT] = (imp_rva, len(desc_blob))

    # 3. Build Delay-Load Import Directory (DIR_DELAY_IMPORT)
    if delay_imports:
        attrs = 0 if delay_import_v1_va else 1
        d_descriptors: list[tuple[int, int]] = []
        for dll, syms in delay_imports.items():
            dll_rva = alloc_cstr(dll)
            thunk_vals = []
            for sym in syms:
                if isinstance(sym, int):
                    thunk_vals.append(ord_flag | (sym & 0xFFFF))
                else:
                    ibn_rva = alloc_bytes(struct.pack('<H', 0) + sym.encode('ascii') + b'\x00', align=2)
                    thunk_vals.append((image_base + ibn_rva) if delay_import_v1_va else ibn_rva)
            thunk_vals.append(0)
            int_bytes = b''.join(struct.pack(ptr_fmt, v) for v in thunk_vals)
            int_rva = alloc_bytes(int_bytes, align=ptr_step)
            dll_ptr = (image_base + dll_rva) if delay_import_v1_va else dll_rva
            int_ptr = (image_base + int_rva) if delay_import_v1_va else int_rva
            d_descriptors.append((dll_ptr, int_ptr))

        ddesc_blob = bytearray()
        for dll_ptr, int_ptr in d_descriptors:
            ddesc_blob.extend(struct.pack('<IIIIIIII', attrs, dll_ptr, 0, int_ptr, int_ptr, 0, 0, 0))
        ddesc_blob.extend(b'\x00' * 32)  # Null terminator descriptor
        dimp_rva = alloc_bytes(bytes(ddesc_blob), align=4)
        data_dirs[DIR_DELAY_IMPORT] = (dimp_rva, len(ddesc_blob))

    if not rdata:
        rdata.extend(b'\x00' * 16)
    rdata_vsize = len(rdata)
    rdata_raw_size = _align(rdata_vsize, 0x200)
    rdata.extend(b'\x00' * (rdata_raw_size - len(rdata)))

    # Assemble DOS + PE headers
    e_lfanew = 0x80
    opt_size = 240 if is64 else 224
    opt = bytearray(opt_size)
    struct.pack_into('<H', opt, 0, magic)
    struct.pack_into('<BB', opt, 2, 14, 44)  # Linker 14.44
    if is64:
        struct.pack_into('<Q', opt, 24, image_base)
        dd_rel = 112
    else:
        struct.pack_into('<I', opt, 28, image_base)
        dd_rel = 96
    struct.pack_into('<II', opt, 32, 0x1000, 0x200)  # SectionAlignment, FileAlignment
    struct.pack_into(
        '<HHHHHH',
        opt,
        40,
        os_version[0],
        os_version[1],
        0,
        0,
        subsystem_version[0],
        subsystem_version[1],
    )
    size_of_image = _align(rdata_rva + rdata_vsize, 0x1000)
    struct.pack_into('<II', opt, 56, size_of_image, rdata_raw_ptr)
    struct.pack_into('<I', opt, 64, checksum)
    struct.pack_into('<HH', opt, 68, subsystem, 0)
    struct.pack_into('<I', opt, dd_rel - 4, 16)
    for idx, (rva, size) in enumerate(data_dirs):
        struct.pack_into('<II', opt, dd_rel + idx * 8, rva, size)

    header = bytearray(rdata_raw_ptr)
    header[0:2] = b'MZ'
    struct.pack_into('<I', header, 0x3C, e_lfanew)
    header[e_lfanew:e_lfanew + 4] = b'PE\x00\x00'
    struct.pack_into('<HHIIIHH', header, e_lfanew + 4, machine, 1, 0, 0, 0, opt_size, 0x2102)
    opt_off = e_lfanew + 24
    header[opt_off:opt_off + opt_size] = opt
    sec_off = opt_off + opt_size
    struct.pack_into(
        '<8sIIIIIIHHI',
        header,
        sec_off,
        b'.rdata\x00\x00',
        rdata_vsize,
        rdata_rva,
        rdata_raw_size,
        rdata_raw_ptr,
        0,
        0,
        0,
        0,
        0x40000040,
    )
    return bytes(header) + bytes(rdata)


UMD_EXPORTS = ['OpenAdapter', 'OpenAdapter10', 'OpenAdapter10_2', 'OpenAdapter12']


class TestWin7PEValidation(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix='vag-pe-test-')
        self.td = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_pe(self, rel_path: str, data: bytes) -> Path:
        out = self.td / rel_path
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
        return out

    def test_valid_pe32_plus_neptune_umd(self) -> None:
        p = self._write_pe(
            'neptune_umd.dll',
            build_synthetic_pe(
                arch='x64',
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI,
                subsystem_version=(6, 0),
                os_version=(6, 0),
                imports={
                    'KERNEL32.dll': ['AcquireSRWLockExclusive', 'SwitchToThread', 'GetTickCount64'],
                    'USER32.dll': ['EnumDisplayDevicesA'],
                    'GDI32.dll': ['CreateDCA', 'DeleteDC'],
                },
                exports=UMD_EXPORTS,
            ),
        )
        res = validate_pe_file(p, role='neptune_umd')
        self.assertEqual(res['arch'], 'x64')
        self.assertEqual(res['role'], 'neptune_umd')
        self.assertEqual(res['subsystem'], IMAGE_SUBSYSTEM_WINDOWS_CUI)
        self.assertEqual(res['subsystem_version'], '6.0')
        self.assertEqual(res['os_version'], '6.0')
        self.assertEqual(res['warnings'], [])
        self.assertEqual(set(res['exports']), set(UMD_EXPORTS))
        self.assertEqual(res['delay_imports'], {})

    def test_valid_pe32_neptune_umd_x86(self) -> None:
        p = self._write_pe(
            'neptune_umd_x86.dll',
            build_synthetic_pe(
                arch='x86',
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI,
                subsystem_version=(6, 0),
                os_version=(6, 0),
                imports={
                    'KERNEL32.dll': ['InitializeCriticalSectionEx', 'GetCurrentThreadId'],
                    'GDI32.dll': ['CreateDCA'],
                },
                exports=UMD_EXPORTS,
            ),
        )
        res = validate_pe_file(p, role='neptune_umd_x86')
        self.assertEqual(res['arch'], 'x86')
        self.assertEqual(res['warnings'], [])

    def test_valid_kernel_driver_x64_and_x86_and_wrong_subsystem(self) -> None:
        for arch in ('x64', 'x86'):
            p = self._write_pe(
                f'viogpu3d_{arch}.sys',
                build_synthetic_pe(
                    arch=arch,
                    subsystem=IMAGE_SUBSYSTEM_NATIVE,
                    subsystem_version=(6, 1),
                    os_version=(6, 1),
                    imports={
                        'ntoskrnl.exe': ['ExAllocatePoolWithTag', 'MmMapIoSpace', 'RtlGetVersion'],
                        'HAL.dll': ['KeQueryPerformanceCounter'],
                    },
                ),
            )
            res = validate_pe_file(p, role='viogpu3d_sys', arch=arch)
            self.assertEqual(res['subsystem'], IMAGE_SUBSYSTEM_NATIVE)
            self.assertEqual(res['arch'], arch)

        bad_sub = self._write_pe(
            'viogpu3d_badsub.sys',
            build_synthetic_pe(
                arch='x64',
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI,
                imports={'ntoskrnl.exe': ['ExAllocatePoolWithTag']},
            ),
        )
        with self.assertRaisesRegex(Win7PEValidationError, 'subsystem 3 not allowed'):
            validate_pe_file(bad_sub, role='viogpu3d_sys', arch='x64')

    def test_valid_setup_with_pr23_setupapi_cfgmgr32_and_ordinals(self) -> None:
        p = self._write_pe(
            'Setup.exe',
            build_synthetic_pe(
                arch='x86',
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_GUI,
                subsystem_version=(6, 0),
                os_version=(6, 0),
                imports={
                    'KERNEL32.dll': ['CreateProcessW', 'SetFileAttributesW', 'TryAcquireSRWLockExclusive'],
                    'SETUPAPI.dll': ['SetupDiGetClassDevsW', 'CM_Get_DevNode_Status'],
                    'CFGMGR32.dll': ['CM_Get_DevNode_Status'],
                    'OLEAUT32.dll': [2, 6, 8],
                    'CRYPT32.dll': ['CertOpenStore'],
                },
            ),
        )
        res = validate_pe_file(p, role='setup')
        self.assertEqual(res['imports']['OLEAUT32.dll'], ['Ordinal#2', 'Ordinal#6', 'Ordinal#8'])

    def test_valid_vag_agent_ordinal_imports(self) -> None:
        p = self._write_pe(
            'vag-agent.exe',
            build_synthetic_pe(
                arch='x64',
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_GUI,
                subsystem_version=(6, 1),
                os_version=(6, 1),
                imports={
                    'KERNEL32.dll': ['CreateThread', 'GetSystemFirmwareTable'],
                    'WS2_32.dll': ['InetNtopW', 115, 116],
                    'WINHTTP.dll': ['WinHttpOpen'],
                    'CRYPT32.dll': ['CertOpenSystemStoreW'],
                },
            ),
        )
        res = validate_pe_file(p, role='vag_agent', arch='x64')
        self.assertIn('Ordinal#115', res['imports']['WS2_32.dll'])
        self.assertIn('Ordinal#116', res['imports']['WS2_32.dll'])

    def test_rejects_issue24_synch_api_set_and_wakebyaddress(self) -> None:
        for arch, role in (('x64', 'neptune_umd'), ('x86', 'neptune_umd_x86')):
            p = self._write_pe(
                f'bad_{role}.dll',
                build_synthetic_pe(
                    arch=arch,
                    subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI,
                    subsystem_version=(6, 0),
                    os_version=(6, 0),
                    imports={
                        'api-ms-win-core-synch-l1-2-0.dll': [
                            'WakeByAddressAll',
                            'WakeByAddressSingle',
                            'WaitOnAddress',
                        ],
                        'KERNEL32.dll': ['GetCurrentThreadId'],
                    },
                    exports=UMD_EXPORTS,
                ),
            )
            with self.assertRaises(Win7PEValidationError) as ctx:
                validate_pe_file(p, role=role)
            msg = str(ctx.exception)
            self.assertIn('api-ms-win-core-synch-l1-2-0.dll', msg)
            self.assertIn('WakeByAddressAll', msg)
            self.assertIn('WakeByAddressSingle', msg)
            self.assertIn('WaitOnAddress', msg)

    def test_rejects_win8plus_symbols_from_allowed_kernel32(self) -> None:
        p = self._write_pe(
            'bad_k32_sym.exe',
            build_synthetic_pe(
                arch='x64',
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI,
                imports={
                    'KERNEL32.dll': ['GetCurrentProcessId', 'GetSystemTimePreciseAsFileTime', 'AddDllDirectory'],
                },
            ),
        )
        with self.assertRaises(Win7PEValidationError) as ctx:
            validate_pe_file(p, role='d3dprobe')
        msg = str(ctx.exception)
        self.assertIn('GetSystemTimePreciseAsFileTime', msg)
        self.assertIn('AddDllDirectory', msg)

    def test_rejects_delay_load_v2_rva_imports(self) -> None:
        for arch, role in (('x64', 'neptune_umd'), ('x86', 'neptune_umd_x86')):
            p = self._write_pe(
                f'delay_v2_{arch}.dll',
                build_synthetic_pe(
                    arch=arch,
                    subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI,
                    imports={'KERNEL32.dll': ['CloseHandle']},
                    delay_imports={
                        'api-ms-win-core-synch-l1-2-0.dll': ['WaitOnAddress'],
                        'KERNEL32.dll': ['DiscardVirtualMemory'],
                    },
                    delay_import_v1_va=False,
                    exports=UMD_EXPORTS,
                ),
            )
            with self.assertRaises(Win7PEValidationError) as ctx:
                validate_pe_file(p, role=role)
            msg = str(ctx.exception)
            self.assertIn('delay-load import', msg)
            self.assertIn('api-ms-win-core-synch-l1-2-0.dll', msg)
            self.assertIn('WaitOnAddress', msg)
            self.assertIn('DiscardVirtualMemory', msg)

    def test_delay_load_v1_va_imports_reject_bad_and_accept_valid(self) -> None:
        # Bad v1 VA-based delay-load (grAttrs == 0) in PE32
        bad = self._write_pe(
            'delay_v1_bad.dll',
            build_synthetic_pe(
                arch='x86',
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI,
                imports={'KERNEL32.dll': ['CloseHandle']},
                delay_imports={
                    'api-ms-win-core-synch-l1-2-0.dll': ['WakeByAddressAll'],
                    'VCRUNTIME140.dll': [1],
                },
                delay_import_v1_va=True,
                exports=UMD_EXPORTS,
            ),
        )
        with self.assertRaises(Win7PEValidationError) as ctx:
            validate_pe_file(bad, role='neptune_umd_x86')
        msg = str(ctx.exception)
        self.assertIn('api-ms-win-core-synch-l1-2-0.dll', msg)
        self.assertIn('WakeByAddressAll', msg)
        self.assertIn('VCRUNTIME140.dll', msg)

        # Valid v1 VA-based delay-load from an allowed Win7 DLL
        good = self._write_pe(
            'delay_v1_good.exe',
            build_synthetic_pe(
                arch='x86',
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_GUI,
                imports={'KERNEL32.dll': ['CloseHandle']},
                delay_imports={'USER32.dll': ['MessageBoxW']},
                delay_import_v1_va=True,
            ),
        )
        res = validate_pe_file(good, role='setup')
        self.assertEqual(res['delay_imports'], {'USER32.dll': ['MessageBoxW']})

    def test_rejects_dynamic_crt_and_umbrella_dlls(self) -> None:
        bad_dlls = [
            'VCRUNTIME140.dll',
            'vcruntime140_1.dll',
            'ucrtbase.dll',
            'MSVCP140.dll',
            'api-ms-win-crt-runtime-l1-1-0.dll',
            'ext-ms-win-ntuser-window-l1-1-0.dll',
            'OneCoreUAP.dll',
            'mincore.dll',
            'CONCRT140.dll',
        ]
        for idx, dll in enumerate(bad_dlls):
            p = self._write_pe(
                f'bad_crt_{idx}.exe',
                build_synthetic_pe(
                    arch='x64',
                    subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI,
                    imports={'KERNEL32.dll': ['ExitProcess'], dll: ['SomeFunc']},
                ),
            )
            with self.assertRaisesRegex(Win7PEValidationError, 'forbidden import DLL'):
                validate_pe_file(p, role='viogpuap', arch='x64')

    def test_rejects_subsystem_version_above_6_1(self) -> None:
        for bad_ver in ((6, 2), (10, 0)):
            p = self._write_pe(
                f'subsys_{bad_ver[0]}_{bad_ver[1]}.exe',
                build_synthetic_pe(
                    arch='x64',
                    subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI,
                    subsystem_version=bad_ver,
                    imports={'KERNEL32.dll': ['ExitProcess']},
                ),
            )
            with self.assertRaisesRegex(Win7PEValidationError, 'SubsystemVersion'):
                validate_pe_file(p, role='viogpuap', arch='x64')

    def test_os_version_above_6_1_warns_and_strict_mode_fails(self) -> None:
        p = self._write_pe(
            'vgpusrv.exe',
            build_synthetic_pe(
                arch='x64',
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI,
                subsystem_version=(6, 1),
                os_version=(10, 0),
                imports={
                    'KERNEL32.dll': ['ExitProcess'],
                    'ADVAPI32.dll': ['StartServiceCtrlDispatcherW'],
                },
            ),
        )
        res = validate_pe_file(p, role='vgpusrv', arch='x64')
        self.assertEqual(res['os_version'], '10.0')
        self.assertEqual(len(res['warnings']), 1)
        self.assertIn('OSVersion 10.0', res['warnings'][0])

        with self.assertRaisesRegex(Win7PEValidationError, 'OSVersion 10.0'):
            validate_pe_file(p, role='vgpusrv', arch='x64', strict_os_version=True)

    def test_rejects_wrong_architecture(self) -> None:
        x86_umd = self._write_pe(
            'wrong_arch_umd.dll',
            build_synthetic_pe(
                arch='x86',
                imports={'KERNEL32.dll': ['CloseHandle']},
                exports=UMD_EXPORTS,
            ),
        )
        with self.assertRaisesRegex(Win7PEValidationError, 'architecture mismatch: got x86, expected x64'):
            validate_pe_file(x86_umd, role='neptune_umd')

        x64_setup = self._write_pe(
            'wrong_arch_setup.exe',
            build_synthetic_pe(
                arch='x64',
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_GUI,
                imports={'KERNEL32.dll': ['ExitProcess']},
            ),
        )
        with self.assertRaisesRegex(Win7PEValidationError, 'architecture mismatch: got x64, expected x86'):
            validate_pe_file(x64_setup, role='setup')

    def test_rejects_missing_umd_exports(self) -> None:
        p = self._write_pe(
            'missing_exp.dll',
            build_synthetic_pe(
                arch='x64',
                imports={'KERNEL32.dll': ['CloseHandle']},
                exports=['OpenAdapter', 'OpenAdapter10', 'OpenAdapter10_2'],
            ),
        )
        with self.assertRaisesRegex(Win7PEValidationError, 'missing required export\\(s\\): OpenAdapter12'):
            validate_pe_file(p, role='neptune_umd')

    def test_rejects_disallowed_dll_for_role(self) -> None:
        p = self._write_pe(
            'disallowed_dll.dll',
            build_synthetic_pe(
                arch='x64',
                imports={
                    'KERNEL32.dll': ['CloseHandle'],
                    'ADVAPI32.dll': ['RegOpenKeyExW'],
                },
                exports=UMD_EXPORTS,
            ),
        )
        with self.assertRaisesRegex(Win7PEValidationError, "disallowed import DLL 'ADVAPI32.dll'"):
            validate_pe_file(p, role='neptune_umd')

    def test_rejects_win8plus_kernel_api(self) -> None:
        p = self._write_pe(
            'bad_sys.sys',
            build_synthetic_pe(
                arch='x64',
                subsystem=IMAGE_SUBSYSTEM_NATIVE,
                imports={
                    'ntoskrnl.exe': ['ExAllocatePool2', 'MmMapIoSpaceEx'],
                    'HAL.dll': ['KeQueryPerformanceCounter'],
                },
            ),
        )
        with self.assertRaises(Win7PEValidationError) as ctx:
            validate_pe_file(p, role='viogpu3d_sys', arch='x64')
        msg = str(ctx.exception)
        self.assertIn('ExAllocatePool2', msg)
        self.assertIn('MmMapIoSpaceEx', msg)

    def test_rejects_truncated_and_corrupt_pe(self) -> None:
        # Empty / non-MZ / bad e_lfanew / bad PE sig
        for label, blob in (
            ('empty', b''),
            ('short', b'MZ' + b'\x00' * 10),
            ('not_mz', b'ELF' + b'\x00' * 128),
            ('bad_lfanew', b'MZ' + b'\x00' * 0x3A + struct.pack('<I', 0xFFFF) + b'\x00' * 64),
            ('bad_pe_sig', b'MZ' + b'\x00' * 0x3A + struct.pack('<I', 0x40) + b'NE\x00\x00' + b'\x00' * 128),
        ):
            with self.subTest(case=label):
                with self.assertRaises(Win7PEValidationError):
                    parse_pe_bytes(blob)

        # Unsupported machine (ARM64 0xAA64)
        arm64 = build_synthetic_pe(arch='x64', machine_override=0xAA64)
        with self.assertRaisesRegex(Win7PEValidationError, 'Unsupported PE machine'):
            parse_pe_bytes(arm64)

        # Mismatched PE32 magic with AMD64 machine
        bad_magic = build_synthetic_pe(arch='x64', magic_override=PE32_MAGIC)
        with self.assertRaisesRegex(Win7PEValidationError, 'magic mismatches machine'):
            parse_pe_bytes(bad_magic)

        # Truncated mid-import-table
        valid_pe = build_synthetic_pe(arch='x64', imports={'KERNEL32.dll': ['CloseHandle']})
        with self.assertRaises(Win7PEValidationError):
            parse_pe_bytes(valid_pe[:0x410])

        # Unmappable import directory RVA
        corrupt_rva = bytearray(valid_pe)
        # DIR_IMPORT RVA is at e_lfanew (0x80) + 4 + 20 + 112 + 8 = 0x110
        struct.pack_into('<I', corrupt_rva, 0x110, 0x99999000)
        with self.assertRaisesRegex(Win7PEValidationError, 'Unmappable import directory RVA'):
            parse_pe_bytes(bytes(corrupt_rva))

        # Invalid delay-load v1 VA < ImageBase
        v1_pe = bytearray(
            build_synthetic_pe(
                arch='x86',
                delay_imports={'KERNEL32.dll': ['CloseHandle']},
                delay_import_v1_va=True,
            )
        )
        # Corrupt delay-load descriptor DLL name VA to 0x100 (< ImageBase 0x10000000)
        dd_dir_off = 0x80 + 4 + 20 + 96 + DIR_DELAY_IMPORT * 8
        dimp_rva = struct.unpack_from('<I', v1_pe, dd_dir_off)[0]
        dimp_file_off = 0x400 + (dimp_rva - 0x1000)
        struct.pack_into('<I', v1_pe, dimp_file_off + 4, 0x100)
        with self.assertRaisesRegex(Win7PEValidationError, 'Invalid VA'):
            parse_pe_bytes(bytes(v1_pe))

    def _populate_valid_iso_stage(self, stage: Path) -> None:
        files: dict[str, bytes] = {
            'Setup.exe': build_synthetic_pe(
                arch='x86',
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_GUI,
                subsystem_version=(6, 0),
                os_version=(6, 0),
                imports={'KERNEL32.dll': ['ExitProcess'], 'SETUPAPI.dll': ['SetupDiGetClassDevsW']},
            ),
            'agent/vag-agent.exe': build_synthetic_pe(
                arch='x64',
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_GUI,
                imports={'KERNEL32.dll': ['ExitProcess'], 'WINHTTP.dll': ['WinHttpOpen']},
            ),
            'agent/vag-agent-x86.exe': build_synthetic_pe(
                arch='x86',
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_GUI,
                imports={'KERNEL32.dll': ['ExitProcess'], 'WS2_32.dll': [115]},
            ),
            'drivers/viogpu3d/neptune_umd.dll': build_synthetic_pe(
                arch='x64',
                imports={'KERNEL32.dll': ['SwitchToThread'], 'USER32.dll': ['EnumDisplayDevicesA'], 'GDI32.dll': ['CreateDCA']},
                exports=UMD_EXPORTS,
            ),
            'drivers/viogpu3d/neptune_umd_x86.dll': build_synthetic_pe(
                arch='x86',
                imports={'KERNEL32.dll': ['SwitchToThread'], 'GDI32.dll': ['CreateDCA']},
                exports=UMD_EXPORTS,
            ),
            'drivers/viogpu3d/viogpu3d.sys': build_synthetic_pe(
                arch='x64',
                subsystem=IMAGE_SUBSYSTEM_NATIVE,
                imports={'ntoskrnl.exe': ['ExAllocatePoolWithTag'], 'HAL.dll': ['KeQueryPerformanceCounter']},
            ),
            'drivers/viogpu3d/vgpusrv.exe': build_synthetic_pe(
                arch='x64',
                imports={'KERNEL32.dll': ['ExitProcess'], 'ADVAPI32.dll': ['SetServiceStatus']},
            ),
            'drivers/viogpu3d/viogpuap.exe': build_synthetic_pe(
                arch='x64',
                imports={'KERNEL32.dll': ['ExitProcess'], 'USER32.dll': ['SetDisplayConfig'], 'GDI32.dll': ['D3DKMTEscape']},
            ),
            'drivers/viogpu3d-x86/neptune_umd.dll': build_synthetic_pe(
                arch='x86',
                imports={'KERNEL32.dll': ['SwitchToThread']},
                exports=UMD_EXPORTS,
            ),
            'drivers/viogpu3d-x86/viogpu3d.sys': build_synthetic_pe(
                arch='x86',
                subsystem=IMAGE_SUBSYSTEM_NATIVE,
                imports={'ntoskrnl.exe': ['ExAllocatePoolWithTag'], 'HAL.dll': ['KeQueryPerformanceCounter']},
            ),
            'drivers/viogpu3d-x86/vgpusrv.exe': build_synthetic_pe(
                arch='x86',
                imports={'KERNEL32.dll': ['ExitProcess'], 'WTSAPI32.dll': ['WTSQueryUserToken']},
            ),
            'drivers/viogpu3d-x86/viogpuap.exe': build_synthetic_pe(
                arch='x86',
                imports={'KERNEL32.dll': ['ExitProcess'], 'USER32.dll': ['QueryDisplayConfig']},
            ),
        }
        for rel, blob in files.items():
            dst = stage / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(blob)
        # Non-PE files should be safely ignored
        (stage / 'README.txt').write_text('hello\n', encoding='utf-8')
        (stage / 'drivers/viogpu3d/viogpu3d.inf').write_text('[Version]\n', encoding='utf-8')

    def test_validate_iso_staging_dir_pass_and_failure_modes(self) -> None:
        stage = self.td / 'VAG_TOOLS'
        self._populate_valid_iso_stage(stage)

        results = validate_iso_staging_dir(stage)
        self.assertEqual(len(results), 12)

        # Inject bad UMD in both x64 and x86 and verify both are aggregated
        bad_x64 = build_synthetic_pe(
            arch='x64',
            imports={'api-ms-win-core-synch-l1-2-0.dll': ['WakeByAddressAll'], 'KERNEL32.dll': ['CloseHandle']},
            exports=UMD_EXPORTS,
        )
        bad_x86 = build_synthetic_pe(
            arch='x86',
            imports={'api-ms-win-core-synch-l1-2-0.dll': ['WaitOnAddress'], 'KERNEL32.dll': ['CloseHandle']},
            exports=UMD_EXPORTS,
        )
        (stage / 'drivers/viogpu3d/neptune_umd.dll').write_bytes(bad_x64)
        (stage / 'drivers/viogpu3d/neptune_umd_x86.dll').write_bytes(bad_x86)
        with self.assertRaises(Win7PEValidationError) as ctx:
            validate_iso_staging_dir(stage)
        msg = str(ctx.exception)
        self.assertIn('failed for 2 of 12 staged PE file(s)', msg)
        self.assertIn('neptune_umd.dll', msg)
        self.assertIn('neptune_umd_x86.dll', msg)

        # Restore valid UMDs, then add an unrecognized PE file -> must fail closed
        self._populate_valid_iso_stage(stage)
        extra = stage / 'tools/unexpected_helper.dll'
        extra.parent.mkdir(parents=True, exist_ok=True)
        extra.write_bytes(build_synthetic_pe(arch='x64', imports={'KERNEL32.dll': ['CloseHandle']}))
        with self.assertRaisesRegex(Win7PEValidationError, 'unrecognized PE binary staged for ISO'):
            validate_iso_staging_dir(stage)

    def test_validate_iso_staging_dir_missing_or_empty(self) -> None:
        with self.assertRaisesRegex(Win7PEValidationError, 'not found'):
            validate_iso_staging_dir(self.td / 'does_not_exist')

        empty = self.td / 'empty_stage'
        empty.mkdir()
        (empty / 'README.txt').write_text('no PEs here\n', encoding='utf-8')
        with self.assertRaisesRegex(Win7PEValidationError, 'No PE binaries'):
            validate_iso_staging_dir(empty)

    def test_cli_exit_codes_and_json(self) -> None:
        valid = self._write_pe(
            'probe.exe',
            build_synthetic_pe(
                arch='x64',
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI,
                imports={'KERNEL32.dll': ['ExitProcess'], 'USER32.dll': ['DestroyWindow']},
            ),
        )
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = cli_main(['--file', str(valid), '--role', 'd3dprobe', '--json'])
        self.assertEqual(rc, 0)
        parsed = json.loads(out_buf.getvalue())
        self.assertEqual(parsed['role'], 'd3dprobe')
        self.assertEqual(parsed['arch'], 'x64')

        # Validation failure -> exit code 1
        bad = self._write_pe(
            'bad_umd.dll',
            build_synthetic_pe(
                arch='x64',
                imports={'api-ms-win-core-synch-l1-2-0.dll': ['WakeByAddressAll']},
                exports=UMD_EXPORTS,
            ),
        )
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = cli_main(['--file', str(bad), '--role', 'neptune_umd'])
        self.assertEqual(rc, 1)
        self.assertIn('WakeByAddressAll', err_buf.getvalue())

        # Stage-dir JSON output -> exit code 0
        stage = self.td / 'stage_cli'
        self._populate_valid_iso_stage(stage)
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = cli_main(['--stage-dir', str(stage), '--json'])
        self.assertEqual(rc, 0)
        stage_json = json.loads(out_buf.getvalue())
        self.assertEqual(len(stage_json), 12)

        # CLI usage errors -> SystemExit(2)
        for bad_argv in (
            ['--file', str(valid)],
            ['--stage-dir', str(stage), '--role', 'setup'],
            ['--stage-dir', str(stage), '--arch', 'x64'],
        ):
            with self.subTest(argv=bad_argv):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as cm:
                        cli_main(bad_argv)
                self.assertEqual(cm.exception.code, 2)

    def test_win8_modern_and_xp_kmd_roles_and_7track_iso_staging(self) -> None:
        # 1. Win8 KMD: OS/SubSys <= 6.2 passes; > 6.2 or ExAllocateTimer/MmMapIoSpaceEx/ExAllocatePool2 fails
        win8_ok = self._write_pe(
            'win8_ok.sys',
            build_synthetic_pe(
                arch='x64',
                subsystem=IMAGE_SUBSYSTEM_NATIVE,
                subsystem_version=(6, 2),
                os_version=(6, 2),
                imports={'ntoskrnl.exe': ['ExAllocatePoolWithTag', 'MmMapIoSpace'], 'HAL.dll': ['KeQueryPerformanceCounter']},
            ),
        )
        self.assertEqual(validate_pe_file(win8_ok, role='viogpu3d_win8_sys', arch='x64')['os_version'], '6.2')

        for label, kw in (
            ('os_10_0', {'subsystem_version': (6, 2), 'os_version': (10, 0), 'imports': {'ntoskrnl.exe': ['ExAllocatePoolWithTag']}}),
            ('subsys_6_3', {'subsystem_version': (6, 3), 'os_version': (6, 2), 'imports': {'ntoskrnl.exe': ['ExAllocatePoolWithTag']}}),
            ('ex_alloc_timer', {'subsystem_version': (6, 2), 'os_version': (6, 2), 'imports': {'ntoskrnl.exe': ['ExAllocateTimer']}}),
            ('mm_map_ex', {'subsystem_version': (6, 2), 'os_version': (6, 2), 'imports': {'ntoskrnl.exe': ['MmMapIoSpaceEx']}}),
            ('ex_alloc_pool2', {'subsystem_version': (6, 2), 'os_version': (6, 2), 'imports': {'ntoskrnl.exe': ['ExAllocatePool2']}}),
        ):
            with self.subTest(win8_bad=label):
                p = self._write_pe(f'win8_bad_{label}.sys', build_synthetic_pe(arch='x64', subsystem=IMAGE_SUBSYSTEM_NATIVE, **kw))
                with self.assertRaises(Win7PEValidationError):
                    validate_pe_file(p, role='viogpu3d_win8_sys', arch='x64')

        # 2. Modern Win10+ KMD: 10.0 + MmMapIoSpaceEx + ExAllocateTimer passes; ExAllocatePool2 fails
        mod_ok = self._write_pe(
            'mod_ok.sys',
            build_synthetic_pe(
                arch='x64',
                subsystem=IMAGE_SUBSYSTEM_NATIVE,
                subsystem_version=(10, 0),
                os_version=(10, 0),
                imports={'ntoskrnl.exe': ['ExAllocatePoolWithTag', 'MmMapIoSpaceEx', 'ExAllocateTimer'], 'HAL.dll': ['KeQueryPerformanceCounter']},
            ),
        )
        self.assertEqual(validate_pe_file(mod_ok, role='viogpu3d_modern_sys', arch='x64')['os_version'], '10.0')

        mod_bad = self._write_pe(
            'mod_bad.sys',
            build_synthetic_pe(
                arch='x64',
                subsystem=IMAGE_SUBSYSTEM_NATIVE,
                subsystem_version=(10, 0),
                os_version=(10, 0),
                imports={'ntoskrnl.exe': ['ExAllocatePool2']},
            ),
        )
        with self.assertRaisesRegex(Win7PEValidationError, 'ExAllocatePool2'):
            validate_pe_file(mod_bad, role='viogpu3d_modern_sys', arch='x64')

        # 3. XP SP3 XDDM miniport: x86 Native 5.1, nonzero checksum, undecorated VIDEOPRT.SYS only
        xp_ok = self._write_pe(
            'xp_ok.sys',
            build_synthetic_pe(
                arch='x86',
                subsystem=IMAGE_SUBSYSTEM_NATIVE,
                subsystem_version=(5, 1),
                os_version=(5, 1),
                checksum=0x00012345,
                imports={'VIDEOPRT.SYS': ['VideoPortInitialize', 'VideoPortMapMemory']},
            ),
        )
        self.assertEqual(validate_pe_file(xp_ok, role='vagvbe_xp_sys', arch='x86')['os_version'], '5.1')

        for label, kw in (
            ('zero_checksum', {'subsystem_version': (5, 1), 'os_version': (5, 1), 'checksum': 0, 'imports': {'VIDEOPRT.SYS': ['VideoPortInitialize']}}),
            ('decorated', {'subsystem_version': (5, 1), 'os_version': (5, 1), 'checksum': 1, 'imports': {'VIDEOPRT.SYS': ['VideoPortInitialize@16']}}),
            ('ntoskrnl', {'subsystem_version': (5, 1), 'os_version': (5, 1), 'checksum': 1, 'imports': {'VIDEOPRT.SYS': ['VideoPortInitialize'], 'ntoskrnl.exe': ['DbgPrint']}}),
            ('os_5_2', {'subsystem_version': (5, 1), 'os_version': (5, 2), 'checksum': 1, 'imports': {'VIDEOPRT.SYS': ['VideoPortInitialize']}}),
        ):
            with self.subTest(xp_bad=label):
                p = self._write_pe(f'xp_bad_{label}.sys', build_synthetic_pe(arch='x86', subsystem=IMAGE_SUBSYSTEM_NATIVE, **kw))
                with self.assertRaises(Win7PEValidationError):
                    validate_pe_file(p, role='vagvbe_xp_sys', arch='x86')

        # 4. Probe (with GDI32+ole32) and vag_dxtest (x64 & x86) pass cleanly
        for arch in ('x64', 'x86'):
            pr = self._write_pe(
                f'd3dprobe_{arch}.exe',
                build_synthetic_pe(
                    arch=arch,
                    subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI,
                    subsystem_version=(5, 1),
                    os_version=(5, 1),
                    imports={'KERNEL32.dll': ['ExitProcess'], 'GDI32.dll': ['ChoosePixelFormat'], 'ole32.dll': ['CoTaskMemAlloc']},
                ),
            )
            self.assertEqual(validate_pe_file(pr, role='d3dprobe', arch=arch)['arch'], arch)
            dt = self._write_pe(
                f'vag_dxtest_{arch}.exe',
                build_synthetic_pe(
                    arch=arch,
                    subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI,
                    subsystem_version=(5, 1),
                    os_version=(5, 1),
                    imports={'KERNEL32.dll': ['ExitProcess'], 'USER32.dll': ['CreateWindowExA'], 'ole32.dll': ['CoTaskMemAlloc']},
                ),
            )
            self.assertEqual(validate_pe_file(dt, role='vag_dxtest', arch=arch)['arch'], arch)

        # 5. Full 7-track ISO staging directory validation (31 PEs) passes, and fails closed on Win8/Modern/XP violations
        stage = self.td / 'VAG_TOOLS_7TRACK'
        self._populate_valid_iso_stage(stage)
        extra_files: dict[str, bytes] = {
            'drivers/wddm-win8-x64/viogpu3d.sys': win8_ok.read_bytes(),
            'drivers/wddm-win8-x64/neptune_umd.dll': (stage / 'drivers/viogpu3d/neptune_umd.dll').read_bytes(),
            'drivers/wddm-win8-x64/neptune_umd_x86.dll': (stage / 'drivers/viogpu3d/neptune_umd_x86.dll').read_bytes(),
            'drivers/wddm-win8-x64/vgpusrv.exe': (stage / 'drivers/viogpu3d/vgpusrv.exe').read_bytes(),
            'drivers/wddm-win8-x64/viogpuap.exe': (stage / 'drivers/viogpu3d/viogpuap.exe').read_bytes(),
            'drivers/wddm-win8-x86/viogpu3d.sys': build_synthetic_pe(
                arch='x86', subsystem=IMAGE_SUBSYSTEM_NATIVE, subsystem_version=(6, 2), os_version=(6, 2),
                imports={'ntoskrnl.exe': ['ExAllocatePoolWithTag'], 'HAL.dll': ['KeQueryPerformanceCounter']},
            ),
            'drivers/wddm-win8-x86/neptune_umd.dll': (stage / 'drivers/viogpu3d-x86/neptune_umd.dll').read_bytes(),
            'drivers/wddm-win8-x86/vgpusrv.exe': (stage / 'drivers/viogpu3d-x86/vgpusrv.exe').read_bytes(),
            'drivers/wddm-win8-x86/viogpuap.exe': (stage / 'drivers/viogpu3d-x86/viogpuap.exe').read_bytes(),
            'drivers/wddm-modern-x64/viogpu3d.sys': mod_ok.read_bytes(),
            'drivers/wddm-modern-x64/neptune_umd.dll': (stage / 'drivers/viogpu3d/neptune_umd.dll').read_bytes(),
            'drivers/wddm-modern-x64/neptune_umd_x86.dll': (stage / 'drivers/viogpu3d/neptune_umd_x86.dll').read_bytes(),
            'drivers/wddm-modern-x64/vgpusrv.exe': (stage / 'drivers/viogpu3d/vgpusrv.exe').read_bytes(),
            'drivers/wddm-modern-x64/viogpuap.exe': (stage / 'drivers/viogpu3d/viogpuap.exe').read_bytes(),
            'drivers/wddm-modern-x86/viogpu3d.sys': build_synthetic_pe(
                arch='x86', subsystem=IMAGE_SUBSYSTEM_NATIVE, subsystem_version=(10, 0), os_version=(10, 0),
                imports={'ntoskrnl.exe': ['ExAllocatePoolWithTag', 'MmMapIoSpaceEx'], 'HAL.dll': ['KeQueryPerformanceCounter']},
            ),
            'drivers/wddm-modern-x86/neptune_umd.dll': (stage / 'drivers/viogpu3d-x86/neptune_umd.dll').read_bytes(),
            'drivers/wddm-modern-x86/vgpusrv.exe': (stage / 'drivers/viogpu3d-x86/vgpusrv.exe').read_bytes(),
            'drivers/wddm-modern-x86/viogpuap.exe': (stage / 'drivers/viogpu3d-x86/viogpuap.exe').read_bytes(),
            'drivers/xp-x86/vagvbe.sys': xp_ok.read_bytes(),
        }
        for rel, blob in extra_files.items():
            dst = stage / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(blob)

        results = validate_iso_staging_dir(stage)
        self.assertEqual(len(results), 31)

        # Corrupt Win8 KMD with Win10-only MmMapIoSpaceEx -> must fail closed
        (stage / 'drivers/wddm-win8-x64/viogpu3d.sys').write_bytes(mod_ok.read_bytes())
        with self.assertRaisesRegex(Win7PEValidationError, 'wddm-win8-x64/viogpu3d.sys'):
            validate_iso_staging_dir(stage)

    def test_viofs_sys_and_virtiofs_svc_roles_and_iso_staging(self) -> None:
        # 1. Valid viofs.sys (KMDF 1.9, OS/SubSys <= 6.1, nonzero checksum) for x64 and x86
        viofs_ok: dict[str, bytes] = {}
        for arch in ('x64', 'x86'):
            blob = build_synthetic_pe(
                arch=arch,
                subsystem=IMAGE_SUBSYSTEM_NATIVE,
                subsystem_version=(6, 1),
                os_version=(6, 1),
                checksum=0x00024680,
                imports={
                    'ntoskrnl.exe': ['ExAllocatePoolWithTag', 'MmMapIoSpace', 'IoGetDevicePropertyData'],
                    'HAL.dll': ['KeQueryPerformanceCounter'],
                    'WDFLDR.SYS': ['WdfVersionBind', 'WdfVersionUnbind'],
                },
            )
            viofs_ok[arch] = blob
            p = self._write_pe(f'viofs_{arch}.sys', blob)
            res = validate_pe_file(p, role='viofs_sys', arch=arch)
            self.assertEqual(res['arch'], arch)
            self.assertEqual(res['os_version'], '6.1')
            self.assertEqual(res['warnings'], [])

        # Fail-closed viofs.sys violations
        for label, kw in (
            ('zero_checksum', {'subsystem_version': (6, 1), 'os_version': (6, 1), 'checksum': 0, 'imports': {'ntoskrnl.exe': ['ExAllocatePoolWithTag']}}),
            ('os_6_2', {'subsystem_version': (6, 1), 'os_version': (6, 2), 'checksum': 1, 'imports': {'ntoskrnl.exe': ['ExAllocatePoolWithTag']}}),
            ('os_10_0', {'subsystem_version': (6, 1), 'os_version': (10, 0), 'checksum': 1, 'imports': {'ntoskrnl.exe': ['ExAllocatePoolWithTag']}}),
            ('subsys_6_2', {'subsystem_version': (6, 2), 'os_version': (6, 1), 'checksum': 1, 'imports': {'ntoskrnl.exe': ['ExAllocatePoolWithTag']}}),
            ('ex_alloc_pool2', {'subsystem_version': (6, 1), 'os_version': (6, 1), 'checksum': 1, 'imports': {'ntoskrnl.exe': ['ExAllocatePool2']}}),
            ('mm_map_ex', {'subsystem_version': (6, 1), 'os_version': (6, 1), 'checksum': 1, 'imports': {'ntoskrnl.exe': ['MmMapIoSpaceEx']}}),
            ('disallowed_dll', {'subsystem_version': (6, 1), 'os_version': (6, 1), 'checksum': 1, 'imports': {'dxgkrnl.sys': ['DxgkInitialize']}}),
            ('empty_imports', {'subsystem_version': (6, 1), 'os_version': (6, 1), 'checksum': 1, 'imports': None}),
        ):
            with self.subTest(viofs_bad=label):
                p = self._write_pe(f'viofs_bad_{label}.sys', build_synthetic_pe(arch='x64', subsystem=IMAGE_SUBSYSTEM_NATIVE, **kw))
                with self.assertRaises(Win7PEValidationError):
                    validate_pe_file(p, role='viofs_sys', arch='x64')

        # 2. Valid virtiofs.exe (x64 & x86) with delay-loaded arch-matched winfsp DLL
        svc_ok: dict[str, bytes] = {}
        for arch, role, fsp_dll, wrong_fsp in (
            ('x64', 'virtiofs_svc_x64', 'winfsp-x64.dll', 'winfsp-x86.dll'),
            ('x86', 'virtiofs_svc_x86', 'winfsp-x86.dll', 'winfsp-x64.dll'),
        ):
            blob = build_synthetic_pe(
                arch=arch,
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI,
                subsystem_version=(6, 1),
                os_version=(6, 1),
                imports={
                    'KERNEL32.dll': ['CreateFileW', 'DeviceIoControl', 'AcquireSRWLockShared'],
                    'ADVAPI32.dll': ['StartServiceCtrlDispatcherW', 'ConvertStringSecurityDescriptorToSecurityDescriptorW'],
                    'USER32.dll': ['RegisterDeviceNotificationW', 'UnregisterDeviceNotification'],
                    'SETUPAPI.dll': ['SetupDiGetClassDevsW'],
                },
                delay_imports={fsp_dll: ['FspServiceRunEx', 'FspFileSystemCreate']},
            )
            svc_ok[arch] = blob
            p = self._write_pe(f'virtiofs_{arch}.exe', blob)
            res = validate_pe_file(p, role=role)
            self.assertEqual(res['arch'], arch)
            self.assertEqual(res['delay_imports'], {fsp_dll: ['FspServiceRunEx', 'FspFileSystemCreate']})

            # Wrong-arch winfsp DLL -> rejected
            bad_fsp = self._write_pe(
                f'virtiofs_badfsp_{arch}.exe',
                build_synthetic_pe(
                    arch=arch,
                    subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI,
                    imports={'KERNEL32.dll': ['ExitProcess']},
                    delay_imports={wrong_fsp: ['FspServiceRunEx']},
                ),
            )
            with self.assertRaisesRegex(Win7PEValidationError, 'disallowed delay-load import DLL'):
                validate_pe_file(bad_fsp, role=role)

            # Win8+ CM_Register_Notification / cfgmgr32.dll -> rejected
            bad_cm = self._write_pe(
                f'virtiofs_badcm_{arch}.exe',
                build_synthetic_pe(
                    arch=arch,
                    subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI,
                    imports={'KERNEL32.dll': ['ExitProcess'], 'CFGMGR32.dll': ['CM_Register_Notification']},
                ),
            )
            with self.assertRaises(Win7PEValidationError) as ctx:
                validate_pe_file(bad_cm, role=role)
            self.assertIn('CM_Register_Notification', str(ctx.exception))

            # OSVersion 10.0 -> rejected strictly even without strict_os_version=True
            bad_os = self._write_pe(
                f'virtiofs_bados_{arch}.exe',
                build_synthetic_pe(
                    arch=arch,
                    subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI,
                    subsystem_version=(6, 1),
                    os_version=(10, 0),
                    imports={'KERNEL32.dll': ['ExitProcess']},
                ),
            )
            with self.assertRaisesRegex(Win7PEValidationError, 'OSVersion 10.0'):
                validate_pe_file(bad_os, role=role)

        # 3. ISO staging dir with VirtIO-FS (12 base + 6 VirtIO-FS = 18 PEs) passes and fails closed
        stage = self.td / 'VAG_TOOLS_VIOFS'
        self._populate_valid_iso_stage(stage)
        viofs_stage_files = {
            'drivers/viofs-win7-x64/viofs.sys': viofs_ok['x64'],
            'drivers/viofs-win7-x86/viofs.sys': viofs_ok['x86'],
            'drivers/viofs-modern-x64/viofs.sys': viofs_ok['x64'],
            'drivers/viofs-modern-x86/viofs.sys': viofs_ok['x86'],
            'tools/virtiofs-x64/virtiofs.exe': svc_ok['x64'],
            'tools/virtiofs-x86/virtiofs.exe': svc_ok['x86'],
        }
        for rel, blob in viofs_stage_files.items():
            dst = stage / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(blob)

        results = validate_iso_staging_dir(stage)
        self.assertEqual(len(results), 18)

        # Corrupt modern viofs.sys with OSVersion 10.0 -> must fail closed (single KMDF 1.9 binary rule)
        (stage / 'drivers/viofs-modern-x64/viofs.sys').write_bytes(
            build_synthetic_pe(
                arch='x64',
                subsystem=IMAGE_SUBSYSTEM_NATIVE,
                subsystem_version=(10, 0),
                os_version=(10, 0),
                checksum=1,
                imports={'ntoskrnl.exe': ['ExAllocatePoolWithTag']},
            )
        )
        with self.assertRaisesRegex(Win7PEValidationError, 'viofs-modern-x64/viofs.sys'):
            validate_iso_staging_dir(stage)

    def test_vista_wddm10_roles_and_iso_staging(self) -> None:
        # 1. Valid Vista WDDM 1.0 KMD (OS=6.0, SubSys=6.0, nonzero checksum, NT 6.0 exports only)
        vista_sys: dict[str, bytes] = {}
        for arch in ('x64', 'x86'):
            blob = build_synthetic_pe(
                arch=arch,
                subsystem=IMAGE_SUBSYSTEM_NATIVE,
                subsystem_version=(6, 0),
                os_version=(6, 0),
                checksum=0x0001A2B3,
                imports={
                    'ntoskrnl.exe': ['ExAllocatePoolWithTag', 'MmMapIoSpace', 'KeSetTimer'],
                    'HAL.dll': ['KeQueryPerformanceCounter'],
                },
            )
            vista_sys[arch] = blob
            p = self._write_pe(f'vista_kmd_{arch}.sys', blob)
            res = validate_pe_file(p, role='viogpu3d_vista_sys', arch=arch)
            self.assertEqual(res['os_version'], '6.0')
            self.assertEqual(res['subsystem_version'], '6.0')
            self.assertEqual(res['warnings'], [])

        # Fail-closed Vista KMD violations (Win7+ OS/SubSys, zero checksum, Win7+/Win8+ kernel exports)
        for label, kw in (
            ('os_6_1', {'subsystem_version': (6, 0), 'os_version': (6, 1), 'checksum': 1, 'imports': {'ntoskrnl.exe': ['ExAllocatePoolWithTag']}}),
            ('subsys_6_1', {'subsystem_version': (6, 1), 'os_version': (6, 0), 'checksum': 1, 'imports': {'ntoskrnl.exe': ['ExAllocatePoolWithTag']}}),
            ('zero_checksum', {'subsystem_version': (6, 0), 'os_version': (6, 0), 'checksum': 0, 'imports': {'ntoskrnl.exe': ['ExAllocatePoolWithTag']}}),
            ('coalescable_timer', {'subsystem_version': (6, 0), 'os_version': (6, 0), 'checksum': 1, 'imports': {'ntoskrnl.exe': ['KeSetCoalescableTimer']}}),
            ('unbiased_time', {'subsystem_version': (6, 0), 'os_version': (6, 0), 'checksum': 1, 'imports': {'ntoskrnl.exe': ['KeQueryUnbiasedInterruptTime']}}),
            ('ex_alloc_pool2', {'subsystem_version': (6, 0), 'os_version': (6, 0), 'checksum': 1, 'imports': {'ntoskrnl.exe': ['ExAllocatePool2']}}),
            ('mm_map_ex', {'subsystem_version': (6, 0), 'os_version': (6, 0), 'checksum': 1, 'imports': {'ntoskrnl.exe': ['MmMapIoSpaceEx']}}),
            ('empty_imports', {'subsystem_version': (6, 0), 'os_version': (6, 0), 'checksum': 1, 'imports': None}),
        ):
            with self.subTest(vista_kmd_bad=label):
                p = self._write_pe(f'vista_kmd_bad_{label}.sys', build_synthetic_pe(arch='x64', subsystem=IMAGE_SUBSYSTEM_NATIVE, **kw))
                with self.assertRaises(Win7PEValidationError):
                    validate_pe_file(p, role='viogpu3d_vista_sys', arch='x64')

        # 2. Valid Vista user-mode helpers & UMDs (OS/SubSys <= 6.0, zero Win7 CCD imports)
        vista_ap: dict[str, bytes] = {}
        vista_srv: dict[str, bytes] = {}
        vista_umd: dict[str, bytes] = {}
        for arch in ('x64', 'x86'):
            ap_blob = build_synthetic_pe(
                arch=arch,
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_GUI,
                subsystem_version=(6, 0),
                os_version=(6, 0),
                imports={
                    'KERNEL32.dll': ['GetModuleHandleW', 'GetProcAddress', 'ExitProcess'],
                    'USER32.dll': ['EnumDisplaySettingsW', 'ChangeDisplaySettingsExW'],
                    'GDI32.dll': ['D3DKMTOpenAdapterFromHdc', 'D3DKMTEscape'],
                },
            )
            srv_blob = build_synthetic_pe(
                arch=arch,
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI,
                subsystem_version=(6, 0),
                os_version=(6, 0),
                imports={
                    'KERNEL32.dll': ['ExitProcess'],
                    'ADVAPI32.dll': ['SetServiceStatus'],
                },
            )
            umd_blob = build_synthetic_pe(
                arch=arch,
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_GUI,
                subsystem_version=(6, 0),
                os_version=(6, 0),
                imports={
                    'KERNEL32.dll': ['SwitchToThread', 'LoadLibraryA'],
                    'USER32.dll': ['EnumDisplayDevicesA'],
                    'GDI32.dll': ['CreateDCA'],
                },
                exports=UMD_EXPORTS,
            )
            vista_ap[arch] = ap_blob
            vista_srv[arch] = srv_blob
            vista_umd[arch] = umd_blob

            self.assertEqual(validate_pe_file(self._write_pe(f'vista_ap_{arch}.exe', ap_blob), role='viogpuap_vista', arch=arch)['os_version'], '6.0')
            self.assertEqual(validate_pe_file(self._write_pe(f'vista_srv_{arch}.exe', srv_blob), role='vgpusrv_vista', arch=arch)['os_version'], '6.0')
            umd_role = 'neptune_umd_vista' if arch == 'x64' else 'neptune_umd_vista_x86'
            self.assertEqual(validate_pe_file(self._write_pe(f'vista_umd_{arch}.dll', umd_blob), role=umd_role, arch=arch)['os_version'], '6.0')

        # Reject Win7 CCD APIs and OSVersion 6.1 in viogpuap_vista
        for ccd_sym in ('SetDisplayConfig', 'QueryDisplayConfig', 'GetDisplayConfigBufferSizes', 'DisplayConfigGetDeviceInfo'):
            with self.subTest(ccd_sym=ccd_sym):
                bad_ap = self._write_pe(
                    f'vista_ap_bad_{ccd_sym}.exe',
                    build_synthetic_pe(
                        arch='x64',
                        subsystem=IMAGE_SUBSYSTEM_WINDOWS_GUI,
                        subsystem_version=(6, 0),
                        os_version=(6, 0),
                        imports={'KERNEL32.dll': ['ExitProcess'], 'USER32.dll': [ccd_sym]},
                    ),
                )
                with self.assertRaisesRegex(Win7PEValidationError, ccd_sym):
                    validate_pe_file(bad_ap, role='viogpuap_vista', arch='x64')

        bad_ap_ver = self._write_pe(
            'vista_ap_os61.exe',
            build_synthetic_pe(
                arch='x64',
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_GUI,
                subsystem_version=(6, 1),
                os_version=(6, 1),
                imports={'KERNEL32.dll': ['ExitProcess']},
            ),
        )
        with self.assertRaisesRegex(Win7PEValidationError, 'SubsystemVersion 6.1'):
            validate_pe_file(bad_ap_ver, role='viogpuap_vista', arch='x64')

        # 3. ISO staging directory with Vista x64 + x86 tracks (12 base + 9 Vista = 21 PEs)
        stage = self.td / 'VAG_TOOLS_VISTA'
        self._populate_valid_iso_stage(stage)
        vista_stage_files = {
            'drivers/vista-x64/viogpu3d.sys': vista_sys['x64'],
            'drivers/vista-x64/neptune_umd.dll': vista_umd['x64'],
            'drivers/vista-x64/neptune_umd_x86.dll': vista_umd['x86'],
            'drivers/vista-x64/vgpusrv.exe': vista_srv['x64'],
            'drivers/vista-x64/viogpuap.exe': vista_ap['x64'],
            'drivers/vista-x86/viogpu3d.sys': vista_sys['x86'],
            'drivers/vista-x86/neptune_umd.dll': vista_umd['x86'],
            'drivers/vista-x86/vgpusrv.exe': vista_srv['x86'],
            'drivers/vista-x86/viogpuap.exe': vista_ap['x86'],
        }
        for rel, blob in vista_stage_files.items():
            dst = stage / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(blob)

        results = validate_iso_staging_dir(stage)
        self.assertEqual(len(results), 21)

        # Corrupt vista-x64/viogpuap.exe with Win7 SetDisplayConfig -> must fail closed
        (stage / 'drivers/vista-x64/viogpuap.exe').write_bytes(
            build_synthetic_pe(
                arch='x64',
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_GUI,
                subsystem_version=(6, 0),
                os_version=(6, 0),
                imports={'KERNEL32.dll': ['ExitProcess'], 'USER32.dll': ['SetDisplayConfig']},
            )
        )
        with self.assertRaisesRegex(Win7PEValidationError, 'vista-x64/viogpuap.exe'):
            validate_iso_staging_dir(stage)

    def test_vulkan_wgl_loader_and_dxil_roles_and_iso_staging(self) -> None:
        vk_icd_exports = ['vk_icdGetInstanceProcAddr', 'vk_icdNegotiateLoaderICDInterfaceVersion']
        wgl_exports = [
            'DrvCreateContext', 'DrvCreateLayerContext', 'DrvDeleteContext', 'DrvSwapBuffers',
            'DrvSetContext', 'DrvGetProcAddress', 'DrvDescribePixelFormat', 'DrvValidateVersion',
        ]
        loader_exports = ['vkGetInstanceProcAddr', 'vkCreateInstance', 'vkEnumerateInstanceExtensionProperties']
        dxil_exports = ['DxcCreateInstance']

        vk_icds: dict[str, bytes] = {}
        wgl_icds: dict[str, bytes] = {}
        loaders: dict[str, bytes] = {}
        dxils: dict[str, bytes] = {}

        for arch in ('x64', 'x86'):
            vk_role = 'vulkan_virtio' if arch == 'x64' else 'vulkan_virtio_x86'
            wgl_role = 'libgallium_wgl' if arch == 'x64' else 'libgallium_wgl_x86'
            ldr_role = 'vulkan_loader' if arch == 'x64' else 'vulkan_loader_x86'
            dxil_role = 'dxil_win10' if arch == 'x64' else 'dxil_win10_x86'

            vk_blob = build_synthetic_pe(
                arch=arch,
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI,
                subsystem_version=(6, 0),
                os_version=(6, 0),
                imports={'KERNEL32.dll': ['GetCurrentThreadId', 'LoadLibraryA'], 'GDI32.dll': ['D3DKMTEscape'], 'WS2_32.dll': [115]},
                exports=vk_icd_exports,
            )
            wgl_blob = build_synthetic_pe(
                arch=arch,
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI,
                subsystem_version=(6, 0),
                os_version=(6, 0),
                imports={'KERNEL32.dll': ['LoadLibraryA'], 'USER32.dll': ['GetDC'], 'GDI32.dll': ['StretchDIBits'], 'WS2_32.dll': [115], 'VERSION.dll': ['GetFileVersionInfoW']},
                exports=wgl_exports,
            )
            ldr_blob = build_synthetic_pe(
                arch=arch,
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_GUI,
                subsystem_version=(6, 1),
                os_version=(6, 1),
                imports={'KERNEL32.dll': ['LoadLibraryW'], 'ADVAPI32.dll': ['RegOpenKeyExW'], 'CFGMGR32.dll': ['CM_Get_Device_ID_ListW']},
                exports=loader_exports,
            )
            dxil_blob = build_synthetic_pe(
                arch=arch,
                subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI,
                subsystem_version=(10, 0),
                os_version=(10, 0),
                imports={'KERNEL32.dll': ['GetCurrentProcessId'], 'api-ms-win-crt-runtime-l1-1-0.dll': ['_initterm']},
                exports=dxil_exports,
            )
            vk_icds[arch] = vk_blob
            wgl_icds[arch] = wgl_blob
            loaders[arch] = ldr_blob
            dxils[arch] = dxil_blob

            self.assertEqual(validate_pe_file(self._write_pe(f'vk_{arch}.dll', vk_blob), role=vk_role)['arch'], arch)
            self.assertEqual(validate_pe_file(self._write_pe(f'wgl_{arch}.dll', wgl_blob), role=wgl_role)['arch'], arch)
            self.assertEqual(validate_pe_file(self._write_pe(f'ldr_{arch}.dll', ldr_blob), role=ldr_role, strict_os_version=True)['arch'], arch)
            self.assertEqual(validate_pe_file(self._write_pe(f'dxil_{arch}.dll', dxil_blob), role=dxil_role)['arch'], arch)

        # Reject missing exports and Win8+ imports on Win7-targeted Vulkan/WGL/Loader binaries
        bad_vk = self._write_pe(
            'bad_vk.dll',
            build_synthetic_pe(arch='x64', imports={'KERNEL32.dll': ['WaitOnAddress']}, exports=['vk_icdGetInstanceProcAddr']),
        )
        with self.assertRaises(Win7PEValidationError) as ctx:
            validate_pe_file(bad_vk, role='vulkan_virtio')
        self.assertIn('WaitOnAddress', str(ctx.exception))
        self.assertIn('vk_icdNegotiateLoaderICDInterfaceVersion', str(ctx.exception))

        bad_wgl = self._write_pe(
            'bad_wgl.dll',
            build_synthetic_pe(arch='x64', imports={'api-ms-win-core-synch-l1-2-0.dll': ['WaitOnAddress']}, exports=['DrvCreateContext']),
        )
        with self.assertRaises(Win7PEValidationError) as ctx:
            validate_pe_file(bad_wgl, role='libgallium_wgl')
        self.assertIn('api-ms-win-core-synch-l1-2-0.dll', str(ctx.exception))
        self.assertIn('DrvSwapBuffers', str(ctx.exception))

        bad_ldr = self._write_pe(
            'bad_ldr.dll',
            build_synthetic_pe(arch='x64', imports={'CFGMGR32.dll': ['CM_Register_Notification']}, exports=loader_exports),
        )
        with self.assertRaisesRegex(Win7PEValidationError, 'CM_Register_Notification'):
            validate_pe_file(bad_ldr, role='vulkan_loader')

        # ISO staging validates Vulkan/WGL ICDs + DXIL (modern) + redist Vulkan Loader
        stage = self.td / 'VAG_TOOLS_VK_GL'
        self._populate_valid_iso_stage(stage)
        extra_files = {
            'drivers/viogpu3d/vulkan_virtio.dll': vk_icds['x64'],
            'drivers/viogpu3d/vulkan_virtio_x86.dll': vk_icds['x86'],
            'drivers/viogpu3d/libgallium_wgl.dll': wgl_icds['x64'],
            'drivers/viogpu3d/libgallium_wgl_x86.dll': wgl_icds['x86'],
            'drivers/viogpu3d-x86/vulkan_virtio.dll': vk_icds['x86'],
            'drivers/viogpu3d-x86/libgallium_wgl.dll': wgl_icds['x86'],
            'drivers/wddm-modern-x64/dxil.dll': dxils['x64'],
            'drivers/wddm-modern-x64/dxil_x86.dll': dxils['x86'],
            'drivers/wddm-modern-x86/dxil.dll': dxils['x86'],
            'redist/vulkan/x64/vulkan-1.dll': loaders['x64'],
            'redist/vulkan/x86/vulkan-1.dll': loaders['x86'],
        }
        for rel, blob in extra_files.items():
            dst = stage / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(blob)

        results = validate_iso_staging_dir(stage)
        self.assertEqual(len(results), 12 + len(extra_files))

        # Corrupt staged vulkan-1.dll with Win8+ symbol -> fail closed
        (stage / 'redist/vulkan/x64/vulkan-1.dll').write_bytes(
            build_synthetic_pe(arch='x64', imports={'KERNEL32.dll': ['GetSystemTimePreciseAsFileTime']}, exports=loader_exports)
        )
        with self.assertRaisesRegex(Win7PEValidationError, 'redist/vulkan/x64/vulkan-1.dll'):
            validate_iso_staging_dir(stage)


if __name__ == '__main__':
    unittest.main()
