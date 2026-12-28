#!/usr/bin/env python3
"""Self-contained unit tests for static Windows kernel .sys stack depth auditing."""
from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_DIR = REPO_ROOT / 'Source/scripts'
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from win7_kernel_stack_audit import (
    CycleAllowlistEntry,
    DIR_EXCEPTION,
    FunctionStackInfo,
    IMAGE_FILE_MACHINE_AMD64,
    IMAGE_FILE_MACHINE_I386,
    IMAGE_SCN_CNT_CODE,
    IMAGE_SCN_MEM_EXECUTE,
    KernelStackAuditError,
    PE32PLUS_MAGIC,
    PE32_MAGIC,
    UNW_FLAG_CHAININFO,
    UWOP_ALLOC_LARGE,
    UWOP_ALLOC_SMALL,
    UWOP_PUSH_NONVOL,
    analyze_x64_callgraph_and_dynamic,
    analyze_x86_frames_and_callgraph,
    audit_pe_stack_from_inputs,
    audit_sys_binary,
    find_llvm_tool,
    inspect_pe_bytes,
    load_cycle_allowlist,
    main as cli_main,
    parse_msvc_map,
    parse_objdump_disassembly,
    parse_pe_x64_unwind_fallback,
    parse_x64_unwind_text,
)


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def _build_synthetic_code_pe(
    *,
    arch: str,
    text_code: bytes,
    pdata_bytes: bytes = b'',
    rdata_bytes: bytes = b'',
) -> bytes:
    """Build a minimal linked PE32/PE32+ executable image with `.text` and optional `.pdata`/`.rdata`."""
    is64 = arch == 'x64'
    machine = IMAGE_FILE_MACHINE_AMD64 if is64 else IMAGE_FILE_MACHINE_I386
    magic = PE32PLUS_MAGIC if is64 else PE32_MAGIC
    image_base = 0x140000000 if is64 else 0x00400000

    sections_in: list[tuple[bytes, bytes, int, int]] = []
    next_rva = 0x1000

    text_rva = next_rva
    text_raw = text_code + b'\x00' * (_align(max(len(text_code), 16), 0x200) - len(text_code))
    sections_in.append((b'.text\x00\x00\x00', text_raw, len(text_code), IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | 0x40000000))
    next_rva += _align(max(len(text_code), 16), 0x1000)

    rdata_rva = 0
    if rdata_bytes:
        rdata_rva = next_rva
        rdata_raw = rdata_bytes + b'\x00' * (_align(len(rdata_bytes), 0x200) - len(rdata_bytes))
        sections_in.append((b'.rdata\x00\x00', rdata_raw, len(rdata_bytes), 0x40000040))
        next_rva += _align(len(rdata_bytes), 0x1000)

    pdata_rva = 0
    if pdata_bytes:
        pdata_rva = next_rva
        pdata_raw = pdata_bytes + b'\x00' * (_align(len(pdata_bytes), 0x200) - len(pdata_bytes))
        sections_in.append((b'.pdata\x00\x00', pdata_raw, len(pdata_bytes), 0x40000040))
        next_rva += _align(len(pdata_bytes), 0x1000)

    e_lfanew = 0x80
    opt_size = 240 if is64 else 224
    headers_size = 0x400
    data_dirs = [(0, 0)] * 16
    if pdata_bytes:
        data_dirs[DIR_EXCEPTION] = (pdata_rva, len(pdata_bytes))

    opt = bytearray(opt_size)
    struct.pack_into('<H', opt, 0, magic)
    struct.pack_into('<I', opt, 16, text_rva)  # AddressOfEntryPoint
    if is64:
        struct.pack_into('<Q', opt, 24, image_base)
        dd_rel = 112
    else:
        struct.pack_into('<I', opt, 28, image_base)
        dd_rel = 96
    struct.pack_into('<II', opt, 32, 0x1000, 0x200)
    struct.pack_into('<HHHHHH', opt, 40, 6, 1, 0, 0, 6, 1)
    struct.pack_into('<II', opt, 56, next_rva, headers_size)
    struct.pack_into('<HH', opt, 68, 1, 0)  # IMAGE_SUBSYSTEM_NATIVE
    struct.pack_into('<I', opt, dd_rel - 4, 16)
    for idx, (rva, sz) in enumerate(data_dirs):
        struct.pack_into('<II', opt, dd_rel + idx * 8, rva, sz)

    hdr = bytearray(headers_size)
    hdr[0:2] = b'MZ'
    struct.pack_into('<I', hdr, 0x3C, e_lfanew)
    hdr[e_lfanew:e_lfanew + 4] = b'PE\x00\x00'
    struct.pack_into('<HHIIIHH', hdr, e_lfanew + 4, machine, len(sections_in), 0, 0, 0, opt_size, 0x0102)
    opt_off = e_lfanew + 24
    hdr[opt_off:opt_off + opt_size] = opt

    sec_off = opt_off + opt_size
    cur_raw_ptr = headers_size
    cur_rva = 0x1000
    body = bytearray()
    for name, raw_blob, vsize, chars in sections_in:
        struct.pack_into(
            '<8sIIIIIIHHI',
            hdr,
            sec_off,
            name,
            vsize,
            cur_rva,
            len(raw_blob),
            cur_raw_ptr,
            0,
            0,
            0,
            0,
            chars,
        )
        sec_off += 40
        cur_raw_ptr += len(raw_blob)
        cur_rva += _align(max(vsize, 16), 0x1000)
        body.extend(raw_blob)

    return bytes(hdr) + bytes(body)


def _pack_x64_unwind_info(alloc_bytes: int, push_count: int, chained_begin_rva: int | None = None) -> bytes:
    """Encode a valid Windows x64 UNWIND_INFO structure."""
    codes: list[tuple[int, int]] = []  # (byte0, byte1) words
    if alloc_bytes > 0:
        if alloc_bytes <= 128 and alloc_bytes % 8 == 0:
            info = (alloc_bytes - 8) // 8
            codes.append((0x04, (info << 4) | UWOP_ALLOC_SMALL))
        elif alloc_bytes % 8 == 0 and (alloc_bytes // 8) <= 0xFFFF:
            codes.append((0x08, (0 << 4) | UWOP_ALLOC_LARGE))
            sz_word = alloc_bytes // 8
            codes.append((sz_word & 0xFF, (sz_word >> 8) & 0xFF))
        else:
            codes.append((0x08, (1 << 4) | UWOP_ALLOC_LARGE))
            codes.append((alloc_bytes & 0xFF, (alloc_bytes >> 8) & 0xFF))
            codes.append(((alloc_bytes >> 16) & 0xFF, (alloc_bytes >> 24) & 0xFF))
    for _ in range(push_count):
        codes.append((0x02, (3 << 4) | UWOP_PUSH_NONVOL))  # RBX

    flags = UNW_FLAG_CHAININFO if chained_begin_rva is not None else 0
    ver_flags = 1 | (flags << 3)
    blob = bytearray(struct.pack('<BBBB', ver_flags, 0x10, len(codes), 0))
    for b0, b1 in codes:
        blob.append(b0)
        blob.append(b1)
    if len(codes) & 1:
        blob.extend(b'\x00\x00')
    if chained_begin_rva is not None:
        blob.extend(struct.pack('<III', chained_begin_rva, chained_begin_rva + 0x10, 0x2000))
    return bytes(blob)


class TestWin7KernelStackAudit(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix='vag-stack-audit-')
        self.td = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_parse_x64_unwind_text_and_chained_info(self) -> None:
        sample = """
UnwindInformation [
  RuntimeFunction {
    StartAddress: (0x140001000)
    EndAddress: (0x140001050)
    UnwindInfoAddress: (0x140010000)
    UnwindInfo {
      Version: 2
      Flags [ (0x0)
      ]
      PrologSize: 16
      FrameRegister: -
      FrameOffset: -
      UnwindCodeCount: 5
      UnwindCodes [
        0x02: EPILOG atend=yes, length=0x2
        0x00: EPILOG padding
        0x10: SAVE_NONVOL reg=RBX, offset=0x30
        0x10: ALLOC_SMALL size=64
        0x06: PUSH_NONVOL reg=RDI
        0x04: PUSH_NONVOL reg=RSI
      ]
    }
  }
  RuntimeFunction {
    StartAddress: (0x140001060)
    EndAddress: (0x1400010A0)
    UnwindInfoAddress: (0x140010020)
    UnwindInfo {
      Version: 1
      Flags [ (0x4)
        ChainInfo (0x4)
      ]
      PrologSize: 8
      FrameRegister: RBP
      FrameOffset: 0
      UnwindCodeCount: 2
      UnwindCodes [
        0x08: ALLOC_LARGE size=256
      ]
      ChainedUnwindInfo {
        StartAddress: (0x140001000)
        EndAddress: (0x140001050)
        UnwindInfoAddress: (0x140010000)
      }
    }
  }
]
"""
        funcs = parse_x64_unwind_text(sample)
        self.assertEqual(set(funcs.keys()), {0x140001000, 0x140001060})
        parent = funcs[0x140001000]
        # 64 alloc + 16 saved + 8 ret = 88 B (SAVE_NONVOL and EPILOG do not add to frame)
        self.assertEqual(parent.alloc_bytes, 64)
        self.assertEqual(parent.saved_regs_bytes, 16)
        self.assertEqual(parent.frame_bytes, 88)

        chained = funcs[0x140001060]
        # Chained adds parent alloc (64) + saved (16) to its own 256 alloc, plus single 8-byte ret
        self.assertEqual(chained.alloc_bytes, 320)
        self.assertEqual(chained.saved_regs_bytes, 16)
        self.assertEqual(chained.frame_bytes, 344)
        self.assertTrue(chained.has_frame_pointer)

    def test_x64_call_chain_dag_and_static_vs_dynamic_chkstk(self) -> None:
        unwind_text = """
UnwindInformation [
  RuntimeFunction {
    StartAddress: (0x140001000)
    EndAddress: (0x140001040)
    UnwindInfoAddress: (0x140010000)
    UnwindInfo {
      UnwindCodes [
        0x10: ALLOC_LARGE size=1024
        0x04: PUSH_NONVOL reg=RBX
      ]
    }
  }
  RuntimeFunction {
    StartAddress: (0x140001040)
    EndAddress: (0x140001080)
    UnwindInfoAddress: (0x140010010)
    UnwindInfo {
      UnwindCodes [
        0x10: ALLOC_LARGE size=512
      ]
    }
  }
  RuntimeFunction {
    StartAddress: (0x140001080)
    EndAddress: (0x1400010C0)
    UnwindInfoAddress: (0x140010020)
    UnwindInfo {
      UnwindCodes [
        0x10: ALLOC_SMALL size=128
      ]
    }
  }
]
"""
        disasm = """
Disassembly of section .text:
140001000: b8 00 04 00 00   mov eax, 0x400
140001005: e8 f6 0f 00 00   call 0x140002000
14000100a: 48 2b e0         sub rsp, rax
14000100d: e8 2e 00 00 00   call 0x140001040
140001012: e8 69 00 00 00   call 0x140001080
140001017: c3               ret
140001040: 48 81 ec 00 02 00 00 sub rsp, 0x200
140001047: e8 34 00 00 00   call 0x140001080
14000104c: c3               ret
140001080: 48 83 ec 80      sub rsp, 0x80
140001084: c3               ret
140002000: ff 25 00 10 00 00 jmp qword ptr [rip + 0x1000] # 0x140012000
"""
        funcs = parse_x64_unwind_text(unwind_text)
        insns = parse_objdump_disassembly(disasm)
        warnings = analyze_x64_callgraph_and_dynamic(funcs, insns, {0x140012000: '__chkstk'})
        self.assertEqual(warnings, [])
        report = audit_pe_stack_from_inputs(arch='x64', funcs=funcs, warnings=warnings)
        self.assertTrue(report['passed'])
        # 0x140001000 (1024+8+8=1040) -> 0x140001040 (512+8=520) -> 0x140001080 (128+8=136) = 1696 B
        self.assertEqual(report['max_function_frame_bytes'], 1040)
        self.assertEqual(report['max_call_chain_bytes'], 1696)
        self.assertFalse(report['flags']['dynamic_stack_allocation'])

        # Now inject a genuine dynamic `sub rsp, rdx` in 0x140001080.
        dyn_disasm = disasm.replace('140001080: 48 83 ec 80      sub rsp, 0x80', '140001080: 48 2b e2         sub rsp, rdx')
        funcs2 = parse_x64_unwind_text(unwind_text)
        warnings2 = analyze_x64_callgraph_and_dynamic(
            funcs2, parse_objdump_disassembly(dyn_disasm), {0x140012000: '__chkstk'}
        )
        self.assertEqual(len(warnings2), 1)
        self.assertIn('dynamic_stack_allocation', warnings2[0])
        rep_warn = audit_pe_stack_from_inputs(arch='x64', funcs=funcs2, warnings=warnings2)
        self.assertTrue(rep_warn['flags']['dynamic_stack_allocation'])
        rep_strict = audit_pe_stack_from_inputs(arch='x64', funcs=funcs2, warnings=warnings2, strict_warnings=True)
        self.assertFalse(rep_strict['passed'])

    def test_cycle_and_recursion_rejection_and_allowlist_proof(self) -> None:
        # Direct self-recursion: A -> A
        fn_self = {
            0x1000: FunctionStackInfo(0x1000, 0x1020, 'SelfRec', alloc_bytes=128, direct_callees={0x1000}),
        }
        rep_self = audit_pe_stack_from_inputs(arch='x64', funcs=fn_self, warnings=[])
        self.assertFalse(rep_self['passed'])
        self.assertEqual(len(rep_self['cycle_violations']), 1)

        # Mutual recursion SCC: A -> B -> A
        fn_mut = {
            0x1000: FunctionStackInfo(0x1000, 0x1020, 'FuncA', alloc_bytes=200, direct_callees={0x1020}),
            0x1020: FunctionStackInfo(0x1020, 0x1040, 'FuncB', alloc_bytes=300, direct_callees={0x1000}),
        }
        rep_mut = audit_pe_stack_from_inputs(arch='x64', funcs=fn_mut, warnings=[])
        self.assertFalse(rep_mut['passed'])
        self.assertEqual(len(rep_mut['cycle_violations']), 1)

        # Allowlist with valid bounded depth and proof passes when total <= limit.
        allow = [CycleAllowlistEntry(nodes=frozenset({'funca', 'funcb'}), max_depth=3, proof='Bounded tree depth <= 3')]
        rep_ok = audit_pe_stack_from_inputs(arch='x64', funcs=fn_mut, warnings=[], allowlist=allow, max_chain=2000)
        self.assertTrue(rep_ok['passed'])
        self.assertEqual(len(rep_ok['allowlisted_cycles']), 1)
        # Depth 3 visits: B(308) -> A(208) -> B(308) = 824 B (or 3 entries into SCC)
        self.assertGreaterEqual(rep_ok['max_call_chain_bytes'], 824)

        # Allowlisted cycle still fails if bounded chain exceeds max_chain!
        rep_over = audit_pe_stack_from_inputs(arch='x64', funcs=fn_mut, warnings=[], allowlist=allow, max_chain=500)
        self.assertFalse(rep_over['passed'])
        self.assertGreater(len(rep_over['chain_violations']), 0)

        # Invalid allowlist with empty proof must be rejected fail-closed.
        bad_allow = self.td / 'bad_allow.json'
        bad_allow.write_text(json.dumps([{'nodes': ['FuncA'], 'max_depth': 2, 'proof': '   '}]), encoding='utf-8')
        with self.assertRaisesRegex(KernelStackAuditError, 'non-empty "proof"'):
            load_cycle_allowlist(bad_allow)

    def test_threshold_violation_failures_x64_and_x86(self) -> None:
        # x64 single function > 2048 B
        big_x64 = {
            0x1000: FunctionStackInfo(0x1000, 0x1050, 'BigFrame', alloc_bytes=2048, ret_addr_bytes=8),
        }
        rep = audit_pe_stack_from_inputs(arch='x64', funcs=big_x64, warnings=[])
        self.assertFalse(rep['passed'])
        self.assertEqual(len(rep['frame_violations']), 1)
        self.assertEqual(rep['frame_violations'][0]['frame_bytes'], 2056)

        # x64 chain > 8192 B while each single function <= 2048 B
        chain_x64: dict[int, FunctionStackInfo] = {}
        for idx in range(5):
            va = 0x1000 + idx * 0x40
            callees = {va + 0x40} if idx < 4 else set()
            chain_x64[va] = FunctionStackInfo(va, va + 0x40, f'F{idx}', alloc_bytes=1800, ret_addr_bytes=8, direct_callees=callees)
        rep_chain = audit_pe_stack_from_inputs(arch='x64', funcs=chain_x64, warnings=[])
        self.assertFalse(rep_chain['passed'])
        self.assertEqual(len(rep_chain['frame_violations']), 0)
        self.assertGreater(len(rep_chain['chain_violations']), 0)
        self.assertEqual(rep_chain['max_call_chain_bytes'], 5 * 1808)

        # x86 single function > 1024 B and chain > 4096 B
        chain_x86: dict[int, FunctionStackInfo] = {}
        for idx in range(5):
            va = 0x401000 + idx * 0x40
            callees = {va + 0x40} if idx < 4 else set()
            chain_x86[va] = FunctionStackInfo(va, va + 0x40, f'X{idx}', alloc_bytes=900, ret_addr_bytes=4, direct_callees=callees)
        rep_x86 = audit_pe_stack_from_inputs(arch='x86', funcs=chain_x86, warnings=[])
        self.assertFalse(rep_x86['passed'])
        self.assertEqual(len(rep_x86['frame_violations']), 0)
        self.assertGreater(len(rep_x86['chain_violations']), 0)
        self.assertEqual(rep_x86['max_call_chain_bytes'], 5 * 904)

    def test_x86_map_parsing_prologues_chkstk_and_dynamic_warning(self) -> None:
        map_text = """
 viogpu3d

 Preferred load address is 00400000

 Start         Length     Name                   Class
 0001:00000000 00002000H .text                   CODE
 0002:00000000 00000400H .rdata                  DATA

  Address         Publics by Value              Rva+Base       Lib:Object
 0000:00000000       ___ImageBase               00400000     <linker-defined>
 0001:00000000       _Caller@4                  00401000 f   driver.obj
 0001:00000040       _EnterHelper@0             00401040 f   driver.obj
 0001:00000080       _ChkstkUser@0              00401080 f   driver.obj
 0001:000000C0       _DynamicAlloca@4           004010C0 f   driver.obj
 0001:00000100       __chkstk                   00401100 f   ntoskrnl.lib
"""
        m_info = parse_msvc_map(map_text, image_base=0x00400000)
        self.assertEqual(m_info.preferred_base, 0x00400000)
        self.assertIn(1, m_info.code_sections)
        self.assertEqual(len(m_info.symbols), 5)

        disasm = """
Disassembly of section .text:
  401000: 55               push ebp
  401001: 8b ec            mov ebp, esp
  401003: 81 ec 00 01 00 00 sub esp, 0x100
  401009: 53               push ebx
  40100a: 56               push esi
  40100b: 6a 01            push 0x1
  40100d: e8 2e 00 00 00   call 0x401040
  401012: 6a 02            push 0x2
  401014: e8 67 00 00 00   call 0x401080
  401019: c9               leave
  40101a: c2 04 00         ret 0x4
  401040: c8 80 00 00      enter 0x80, 0x0
  401044: c9               leave
  401045: c3               ret
  401080: 55               push ebp
  401081: 8b ec            mov ebp, esp
  401083: b8 00 05 00 00   mov eax, 0x500
  401088: e8 73 00 00 00   call 0x401100
  40108d: c9               leave
  40108e: c3               ret
  4010c0: 55               push ebp
  4010c1: 8b ec            mov ebp, esp
  4010c3: 8b 45 08         mov eax, dword ptr [ebp + 0x8]
  4010c6: e8 35 00 00 00   call 0x401100
  4010cb: c9               leave
  4010cc: c3               ret
"""
        funcs = {
            0x401000: FunctionStackInfo(0x401000, 0x401040, '_Caller@4', ret_addr_bytes=4),
            0x401040: FunctionStackInfo(0x401040, 0x401080, '_EnterHelper@0', ret_addr_bytes=4),
            0x401080: FunctionStackInfo(0x401080, 0x4010C0, '_ChkstkUser@0', ret_addr_bytes=4),
            0x4010C0: FunctionStackInfo(0x4010C0, 0x401100, '_DynamicAlloca@4', ret_addr_bytes=4),
        }
        insns = parse_objdump_disassembly(disasm)
        warnings = analyze_x86_frames_and_callgraph(funcs, insns, {}, chkstk_thunks={0x401100})
        # _Caller@4: 0x100 (256) alloc + 12 saved (ebp,ebx,esi) + 4 outgoing arg + 4 ret = 276 B
        self.assertEqual(funcs[0x401000].frame_bytes, 276)
        # _EnterHelper@0: enter 0x80, 0 -> 4 + 128 = 132 alloc + 4 ret = 136 B
        self.assertEqual(funcs[0x401040].frame_bytes, 136)
        # _ChkstkUser@0: 0x500 (1280) via static mov eax, 0x500; call __chkstk + 4 saved (ebp) + 4 ret = 1288 B
        self.assertEqual(funcs[0x401080].frame_bytes, 1288)
        self.assertFalse(funcs[0x401080].dynamic_stack)
        # _DynamicAlloca@4: eax loaded from [ebp+8] -> dynamic warning!
        self.assertTrue(funcs[0x4010C0].dynamic_stack)
        self.assertEqual(len(warnings), 1)
        self.assertIn('_DynamicAlloca@4', warnings[0])

        report = audit_pe_stack_from_inputs(arch='x86', funcs=funcs, warnings=warnings, boundaries_source='map')
        self.assertFalse(report['passed'])  # 1288 B > 1024 B limit
        self.assertEqual(report['max_function_frame_bytes'], 1288)
        self.assertEqual(report['max_call_chain_bytes'], 276 + 1288)
        self.assertTrue(report['flags']['dynamic_stack_allocation'])

    def test_zero_functions_never_silently_reports_zero_and_fails_closed(self) -> None:
        rep = audit_pe_stack_from_inputs(arch='x86', funcs={}, warnings=[])
        self.assertFalse(rep['passed'])
        self.assertIsNone(rep['max_function_frame_bytes'])
        self.assertIsNone(rep['max_call_chain_bytes'])
        self.assertTrue(rep['flags']['unresolvable_boundaries'])
        self.assertTrue(any('unresolvable_function_boundaries' in w for w in rep['warnings']))

    def test_end_to_end_synthetic_pe_x64_and_x86_audit_and_cli(self) -> None:
        if find_llvm_tool('llvm-objdump') is None:
            self.skipTest('llvm-objdump/objdump not available on host')

        # Build a real x64 PE with two functions:
        # FuncA @ 0x140001000: push rbx; sub rsp, 0x40; call FuncB; add rsp, 0x40; pop rbx; ret
        # FuncB @ 0x140001020: sub rsp, 0x20; add rsp, 0x20; ret
        func_a = bytes([
            0x53,                          # push rbx
            0x48, 0x83, 0xEC, 0x40,        # sub rsp, 0x40
            0xE8, 0x16, 0x00, 0x00, 0x00,  # call +0x16 -> offset 0x20
            0x48, 0x83, 0xC4, 0x40,        # add rsp, 0x40
            0x5B,                          # pop rbx
            0xC3,                          # ret
        ])
        pad = b'\xCC' * (0x20 - len(func_a))
        func_b = bytes([
            0x48, 0x83, 0xEC, 0x20,        # sub rsp, 0x20
            0x48, 0x83, 0xC4, 0x20,        # add rsp, 0x20
            0xC3,                          # ret
        ])
        text_x64 = func_a + pad + func_b

        uw_a = _pack_x64_unwind_info(alloc_bytes=0x40, push_count=1)
        uw_b = _pack_x64_unwind_info(alloc_bytes=0x20, push_count=0)
        uw_b_off = _align(len(uw_a), 4)
        rdata_x64 = uw_a + b'\x00' * (uw_b_off - len(uw_a)) + uw_b
        # .rdata is at RVA 0x2000; .pdata entries reference (BeginRVA, EndRVA, UnwindInfoRVA)
        pdata_x64 = struct.pack('<III', 0x1000, 0x1000 + len(func_a), 0x2000) + struct.pack(
            '<III', 0x1020, 0x1020 + len(func_b), 0x2000 + uw_b_off
        )
        pe_x64_bytes = _build_synthetic_code_pe(arch='x64', text_code=text_x64, rdata_bytes=rdata_x64, pdata_bytes=pdata_x64)
        pe_x64 = self.td / 'synth_x64.sys'
        pe_x64.write_bytes(pe_x64_bytes)

        # Verify pure-Python fallback matches audit_sys_binary results.
        pe_info = inspect_pe_bytes(pe_x64_bytes)
        fb_funcs = parse_pe_x64_unwind_fallback(pe_x64_bytes, pe_info)
        self.assertEqual(fb_funcs[0x140001000].frame_bytes, 0x40 + 8 + 8)
        self.assertEqual(fb_funcs[0x140001020].frame_bytes, 0x20 + 8)

        rep_x64 = audit_sys_binary(pe_x64, arch='x64')
        self.assertTrue(rep_x64['passed'])
        self.assertEqual(rep_x64['function_count'], 2)
        self.assertEqual(rep_x64['direct_edge_count'], 1)
        self.assertEqual(rep_x64['max_function_frame_bytes'], 80)
        self.assertEqual(rep_x64['max_call_chain_bytes'], 120)

        # Verify pure-Python .pdata fallback path when llvm-readobj is unavailable (e.g. minimal CI host).
        real_find = find_llvm_tool
        with mock.patch(
            'win7_kernel_stack_audit.find_llvm_tool',
            side_effect=lambda name, override=None: None if name == 'llvm-readobj' else real_find(name, override),
        ):
            rep_fb = audit_sys_binary(pe_x64, arch='x64')
        self.assertEqual(rep_fb['boundaries_source'], 'pe-pdata-fallback')
        self.assertEqual(rep_fb['max_function_frame_bytes'], 80)
        self.assertEqual(rep_fb['max_call_chain_bytes'], 120)

        # Verify auto-discovered llvm-readobj crash (e.g. LLVM 15 SIGTRAP rc=-5 on Win64EH v2 EPILOG)
        # falls back cleanly to pure-Python .pdata with a note, whereas explicit --llvm-readobj fails closed.
        crashing_tool = self.td / 'fake_crash_readobj.sh'
        crashing_tool.write_text('#!/bin/sh\necho "simulated crash" >&2\nexit 133\n', encoding='utf-8')
        crashing_tool.chmod(0o755)
        with mock.patch(
            'win7_kernel_stack_audit.find_llvm_tool',
            side_effect=lambda name, override=None: (
                str(crashing_tool) if (name == 'llvm-readobj' and override is None) else real_find(name, override)
            ),
        ):
            rep_crash_fb = audit_sys_binary(pe_x64, arch='x64')
        self.assertTrue(rep_crash_fb['passed'])
        self.assertEqual(rep_crash_fb['boundaries_source'], 'pe-pdata-fallback')
        self.assertEqual(rep_crash_fb['max_call_chain_bytes'], 120)
        self.assertTrue(any('llvm_readobj_fallback' in n for n in rep_crash_fb['notes']))

        with self.assertRaisesRegex(KernelStackAuditError, 'rc=133'):
            audit_sys_binary(pe_x64, arch='x64', llvm_readobj=str(crashing_tool))

        # CLI JSON pass (exit 0) and threshold failure (exit 1) and arch mismatch (exit 2).
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli_main([str(pe_x64), '--arch', 'x64', '--json'])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.getvalue())['max_call_chain_bytes'], 120)

        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli_main([str(pe_x64), '--max-chain', '100'])
        self.assertEqual(rc, 1)
        self.assertIn('CALL-CHAIN VIOLATIONS', out.getvalue())

        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli_main([str(pe_x64), '--arch', 'x86'])
        self.assertEqual(rc, 2)
        self.assertIn('Architecture mismatch', err.getvalue())

        # Build a real x86 PE with two functions and verify both no-map warning and --map exact mode!
        x86_a = bytes([
            0x55,                          # push ebp
            0x89, 0xE5,                    # mov ebp, esp
            0x83, 0xEC, 0x40,              # sub esp, 0x40
            0xE8, 0x15, 0x00, 0x00, 0x00,  # call +0x15 -> offset 0x20
            0xC9,                          # leave
            0xC3,                          # ret
        ])
        x86_b = bytes([
            0x55,                          # push ebp
            0x89, 0xE5,                    # mov ebp, esp
            0x83, 0xEC, 0x20,              # sub esp, 0x20
            0xC9,                          # leave
            0xC3,                          # ret
        ])
        text_x86 = x86_a + b'\xCC' * (0x20 - len(x86_a)) + x86_b
        pe_x86 = self.td / 'synth_x86.sys'
        pe_x86.write_bytes(_build_synthetic_code_pe(arch='x86', text_code=text_x86))

        rep_no_map = audit_sys_binary(pe_x86, arch='x86')
        self.assertTrue(rep_no_map['passed'])
        self.assertTrue(rep_no_map['flags']['unresolvable_boundaries'])
        self.assertGreater(len(rep_no_map['warnings']), 0)
        # FuncA: 0x40 + 4(ebp) + 4(ret) = 72; FuncB: 0x20 + 4 + 4 = 40; Chain = 112
        self.assertEqual(rep_no_map['max_function_frame_bytes'], 72)
        self.assertEqual(rep_no_map['max_call_chain_bytes'], 112)

        map_file = self.td / 'synth_x86.map'
        map_file.write_text(
            ' Preferred load address is 00400000\n'
            ' Start         Length     Name                   Class\n'
            ' 0001:00000000 00000100H .text                   CODE\n'
            '  Address         Publics by Value              Rva+Base       Lib:Object\n'
            ' 0001:00000000       _DriverEntry@8             00401000 f   drv.obj\n'
            ' 0001:00000020       _Helper@0                  00401020 f   drv.obj\n',
            encoding='utf-8',
        )
        rep_with_map = audit_sys_binary(pe_x86, arch='x86', map_path=map_file)
        self.assertTrue(rep_with_map['passed'])
        self.assertFalse(rep_with_map['flags']['unresolvable_boundaries'])
        self.assertEqual(rep_with_map['boundaries_source'], 'map')
        self.assertEqual(rep_with_map['max_call_chain_bytes'], 112)
        self.assertEqual(rep_with_map['top_functions'][0]['name'], '_DriverEntry@8')

    def test_real_driver_binaries_if_present(self) -> None:
        """Smoke-test real locally staged driver binaries when present on disk."""
        if find_llvm_tool('llvm-objdump') is None:
            self.skipTest('llvm-objdump/objdump not available on host')

        xp_sys = REPO_ROOT / 'Source/Build/Win7-Drivers/xp-x86/vagvbe.sys'
        if xp_sys.is_file():
            rep_xp = audit_sys_binary(xp_sys, arch='x86')
            self.assertEqual(rep_xp['arch'], 'x86')
            self.assertTrue(rep_xp['passed'])
            self.assertTrue(rep_xp['flags']['unresolvable_boundaries'])
            self.assertGreater(rep_xp['function_count'], 0)
            self.assertGreater(rep_xp['max_function_frame_bytes'], 0)

        w7_x64 = REPO_ROOT / 'Source/Build/Win7-Drivers/pkg58220/viogpu3d.sys'
        if w7_x64.is_file():
            rep_x64 = audit_sys_binary(w7_x64, arch='x64')
            self.assertEqual(rep_x64['arch'], 'x64')
            self.assertGreater(rep_x64['function_count'], 100)
            self.assertEqual(rep_x64['cycle_violations'], [])
            # Verify pure-Python .pdata fallback agrees with llvm-readobj on real binary.
            raw = w7_x64.read_bytes()
            fb = parse_pe_x64_unwind_fallback(raw, inspect_pe_bytes(raw))
            self.assertEqual(len(fb), rep_x64['function_count'])
            self.assertEqual(max(f.frame_bytes for f in fb.values()), rep_x64['max_function_frame_bytes'])

            # If Homebrew llvm@15 is installed (known Win64EH v2 EPILOG crash), verify auto-fallback recovers.
            llvm15_ro = Path('/opt/homebrew/opt/llvm@15/bin/llvm-readobj')
            if llvm15_ro.is_file():
                real_find = find_llvm_tool
                with mock.patch(
                    'win7_kernel_stack_audit.find_llvm_tool',
                    side_effect=lambda name, override=None: (
                        str(llvm15_ro) if (name == 'llvm-readobj' and override is None) else real_find(name, override)
                    ),
                ):
                    rep_l15 = audit_sys_binary(w7_x64, arch='x64')
                self.assertEqual(rep_l15['boundaries_source'], 'pe-pdata-fallback')
                self.assertEqual(rep_l15['function_count'], rep_x64['function_count'])
                self.assertEqual(rep_l15['max_function_frame_bytes'], rep_x64['max_function_frame_bytes'])
                self.assertEqual(rep_l15['max_call_chain_bytes'], rep_x64['max_call_chain_bytes'])
                self.assertTrue(any('llvm_readobj_fallback' in n for n in rep_l15['notes']))


if __name__ == '__main__':
    unittest.main()
