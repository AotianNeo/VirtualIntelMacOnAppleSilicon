#!/usr/bin/env python3
"""Static kernel stack depth auditor for linked Windows x64 and x86 .sys drivers.

Audits compiled Windows kernel-mode driver images (`.sys`) without external
Python dependencies:

- **x64 PE32+**: parses `.pdata` / `RUNTIME_FUNCTION` + `UNWIND_INFO` via
  `llvm-readobj --unwind` (with a pure-Python PE `.pdata`/`UNWIND_INFO` fallback
  when `llvm-readobj` is not installed) and disassembles direct `call` edges
  with `llvm-objdump -d` to compute single-function frame sizes and worst-case
  direct call-chain stack depth via memoized DFS.
- **x86 PE32**: uses an optional MSVC linker `/MAP` symbol table (`--map`) for
  exact function boundaries, combined with `llvm-objdump -d` prologue and stack
  probe parsing (`sub esp, imm`, `enter`, callee-saved `push`, and
  `_chkstk`/`_alloca_probe` probes). When no `.map` file is supplied or dynamic
  stack allocations are detected, emits explicit structured warnings and flags
  rather than silently reporting zero.
- **Recursion / Cycles**: detects direct self-recursion and mutual-recursion
  strongly connected components (Tarjan SCC) and fails closed unless an
  allowlist entry with an explicit bounded depth and non-empty proof is supplied.
"""
from __future__ import annotations

import argparse
import bisect
from collections import defaultdict
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
from typing import Any

IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_AMD64 = 0x8664

PE32_MAGIC = 0x010B
PE32PLUS_MAGIC = 0x020B

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000

DIR_EXPORT = 0
DIR_IMPORT = 1
DIR_RESOURCE = 2
DIR_EXCEPTION = 3
DIR_BASERELOC = 5
DIR_DEBUG = 6
DIR_LOAD_CONFIG = 10
DIR_IAT = 12
DIR_DELAY_IMPORT = 13

UNW_FLAG_CHAININFO = 0x04

UWOP_PUSH_NONVOL = 0
UWOP_ALLOC_LARGE = 1
UWOP_ALLOC_SMALL = 2
UWOP_SET_FPREG = 3
UWOP_SAVE_NONVOL = 4
UWOP_SAVE_NONVOL_FAR = 5
UWOP_EPILOG = 6
UWOP_SPARE_CODE = 7
UWOP_SAVE_XMM128 = 8
UWOP_SAVE_XMM128_FAR = 9
UWOP_PUSH_MACHFRAME = 10

DEFAULT_THRESHOLDS: dict[str, dict[str, int]] = {
    'x64': {'max_frame': 2048, 'max_chain': 8192},
    'x86': {'max_frame': 1024, 'max_chain': 4096},
}

CHKSTK_SYMBOL_NAMES: frozenset[str] = frozenset((
    '__chkstk',
    '_chkstk',
    'chkstk',
    '___chkstk_ms',
    '__chkstk_ms',
    '_alloca_probe',
    '__alloca_probe',
    '_alloca_probe_16',
    '__alloca_probe_16',
    '_alloca_probe_8',
    '__alloca_probe_8',
    'alloca_probe',
    'alloca_probe_16',
    'alloca_probe_8',
))

X86_CALLEE_SAVED_REGS: frozenset[str] = frozenset(('ebp', 'ebx', 'esi', 'edi'))
X86_NON_COMPILER_MNEMONICS: frozenset[str] = frozenset((
    'arpl', 'bound', 'aaa', 'aad', 'aam', 'aas', 'daa', 'das', 'into',
    'insb', 'insw', 'insd', 'outsb', 'outsw', 'outsd', 'popal', 'pushal',
    'salc', 'icebp', 'lds', 'les', 'lss', 'lfs', 'lgs',
))
X86_TERMINATOR_MNEMONICS: frozenset[str] = frozenset(('ret', 'retf', 'iret', 'iretd', 'int3', 'ud2', 'jmp'))
X86_BRANCH_MNEMONICS: frozenset[str] = frozenset((
    'ja', 'jae', 'jb', 'jbe', 'jc', 'jcxz', 'jecxz', 'je', 'jg', 'jge', 'jl',
    'jle', 'jna', 'jnae', 'jnb', 'jnbe', 'jnc', 'jne', 'jng', 'jnge', 'jnl',
    'jnle', 'jno', 'jnp', 'jns', 'jnz', 'jo', 'jp', 'jpe', 'jpo', 'js', 'jz',
    'jmp', 'loop', 'loope', 'loopne',
))


class KernelStackAuditError(RuntimeError):
    """Raised when the PE image, map file, allowlist, or required tool is invalid."""


@dataclass(frozen=True)
class PESection:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_ptr: int
    characteristics: int

    @property
    def span(self) -> int:
        return max(self.virtual_size, self.raw_size)

    @property
    def is_executable(self) -> bool:
        return bool(self.characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE))


@dataclass(frozen=True)
class PEImageInfo:
    arch: str
    is_pe32_plus: bool
    image_base: int
    entry_point_va: int
    sections: tuple[PESection, ...]
    data_dirs: tuple[tuple[int, int], ...]
    iat_va_to_symbol: dict[int, str]
    exports_va_to_symbol: dict[int, str]
    non_code_va_ranges: tuple[tuple[int, int], ...]


@dataclass
class FunctionStackInfo:
    start_va: int
    end_va: int
    name: str
    alloc_bytes: int = 0
    saved_regs_bytes: int = 0
    machframe_bytes: int = 0
    align_slack_bytes: int = 0
    outgoing_args_bytes: int = 0
    ret_addr_bytes: int = 8
    has_frame_pointer: bool = False
    dynamic_stack: bool = False
    dynamic_reasons: list[str] = field(default_factory=list)
    chained_parent_va: int | None = None
    direct_callees: set[int] = field(default_factory=set)
    indirect_calls: int = 0

    @property
    def prologue_bytes(self) -> int:
        return (
            self.alloc_bytes
            + self.saved_regs_bytes
            + self.machframe_bytes
            + self.align_slack_bytes
            + self.outgoing_args_bytes
        )

    @property
    def frame_bytes(self) -> int:
        return self.prologue_bytes + self.ret_addr_bytes


@dataclass(frozen=True)
class DisasmInstruction:
    va: int
    mnemonic: str
    operands: str
    comment_va: int | None
    section: str


@dataclass(frozen=True)
class MapSymbol:
    section_idx: int
    offset: int
    name: str
    va: int
    is_function: bool


@dataclass(frozen=True)
class MSVCMapInfo:
    preferred_base: int | None
    code_sections: dict[int, tuple[str, int]]
    symbols: tuple[MapSymbol, ...]


@dataclass(frozen=True)
class CycleAllowlistEntry:
    nodes: frozenset[str]
    max_depth: int
    proof: str


def _normalize_symbol(name: str) -> str:
    s = name.strip()
    if s.startswith('__imp_'):
        s = s[6:]
    at_idx = s.find('@')
    if at_idx > 0 and s[at_idx + 1:].isdigit():
        s = s[:at_idx]
    return s.lower()


def is_chkstk_symbol(name: str) -> bool:
    return _normalize_symbol(name) in CHKSTK_SYMBOL_NAMES


def _rva_to_offset(rva: int, sections: tuple[PESection, ...], data_len: int) -> int | None:
    if rva < 0:
        return None
    for sec in sections:
        if sec.virtual_address <= rva < sec.virtual_address + sec.span:
            delta = rva - sec.virtual_address
            if delta >= sec.raw_size:
                return None
            off = sec.raw_ptr + delta
            if 0 <= off < data_len:
                return off
    return None


def _read_cstr_with_len(data: bytes, offset: int | None) -> tuple[str, int] | None:
    if offset is None or offset < 0 or offset >= len(data):
        return None
    end = data.find(b'\x00', offset, min(len(data), offset + 4096))
    if end == -1:
        return None
    try:
        text = data[offset:end].decode('ascii')
    except UnicodeDecodeError:
        return None
    return text, (end - offset) + 1


def _merge_ranges(ranges: list[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    valid = sorted((a, b) for a, b in ranges if b > a)
    if not valid:
        return ()
    merged: list[tuple[int, int]] = [valid[0]]
    for a, b in valid[1:]:
        pa, pb = merged[-1]
        if a <= pb:
            merged[-1] = (pa, max(pb, b))
        else:
            merged.append((a, b))
    return tuple(merged)


def inspect_pe_bytes(data: bytes) -> PEImageInfo:
    """Parse minimal PE32 / PE32+ headers, sections, IAT symbols, exports, and data ranges."""
    if len(data) < 0x40 or data[:2] != b'MZ':
        raise KernelStackAuditError('Input is not a valid PE image (missing MZ header)')
    e_lfanew = struct.unpack_from('<I', data, 0x3C)[0]
    if e_lfanew < 0x40 or e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b'PE\x00\x00':
        raise KernelStackAuditError(f'Invalid PE signature offset 0x{e_lfanew:x}')

    coff_off = e_lfanew + 4
    machine, num_sections, _ts, _sym_ptr, _num_syms, opt_size, _chars = struct.unpack_from(
        '<HHIIIHH', data, coff_off
    )
    if machine == IMAGE_FILE_MACHINE_AMD64:
        arch = 'x64'
    elif machine == IMAGE_FILE_MACHINE_I386:
        arch = 'x86'
    else:
        raise KernelStackAuditError(f'Unsupported PE machine architecture 0x{machine:04x}')

    opt_off = coff_off + 20
    if opt_size < 96 or opt_off + opt_size > len(data):
        raise KernelStackAuditError(f'Invalid PE Optional Header size {opt_size}')

    magic = struct.unpack_from('<H', data, opt_off)[0]
    if magic == PE32PLUS_MAGIC:
        is_pe32_plus = True
        if arch != 'x64':
            raise KernelStackAuditError('PE32+ optional header magic mismatches machine x86')
        dd_rel = 112
        image_base = struct.unpack_from('<Q', data, opt_off + 24)[0]
    elif magic == PE32_MAGIC:
        is_pe32_plus = False
        if arch != 'x86':
            raise KernelStackAuditError('PE32 optional header magic mismatches machine x64')
        dd_rel = 96
        image_base = struct.unpack_from('<I', data, opt_off + 28)[0]
    else:
        raise KernelStackAuditError(f'Unsupported PE Optional Header magic 0x{magic:04x}')

    if opt_size < dd_rel:
        raise KernelStackAuditError(f'Truncated PE Optional Header ({opt_size} < {dd_rel})')

    entry_rva = struct.unpack_from('<I', data, opt_off + 16)[0]
    entry_va = (image_base + entry_rva) if entry_rva else 0
    num_rva_and_sizes = struct.unpack_from('<I', data, opt_off + dd_rel - 4)[0]
    max_dirs = min(num_rva_and_sizes, (opt_size - dd_rel) // 8, 16)
    data_dirs = tuple(
        struct.unpack_from('<II', data, opt_off + dd_rel + idx * 8)
        for idx in range(max_dirs)
    )

    sec_off = opt_off + opt_size
    if num_sections == 0 or sec_off + num_sections * 40 > len(data):
        raise KernelStackAuditError(f'Invalid or truncated section table ({num_sections} sections)')

    sections_list: list[PESection] = []
    for idx in range(num_sections):
        so = sec_off + idx * 40
        sec_name = data[so:so + 8].rstrip(b'\x00').decode('ascii', errors='replace')
        vsize, vaddr, rawsize, rawptr = struct.unpack_from('<IIII', data, so + 8)
        chars = struct.unpack_from('<I', data, so + 36)[0]
        sections_list.append(PESection(sec_name, vsize, vaddr, rawsize, rawptr, chars))
    sections = tuple(sections_list)

    non_code_ranges: list[tuple[int, int]] = []
    for dir_idx in (
        DIR_EXPORT,
        DIR_IMPORT,
        DIR_RESOURCE,
        DIR_EXCEPTION,
        DIR_BASERELOC,
        DIR_DEBUG,
        DIR_LOAD_CONFIG,
        DIR_IAT,
        DIR_DELAY_IMPORT,
    ):
        if dir_idx < len(data_dirs):
            rva, sz = data_dirs[dir_idx]
            if rva and sz:
                non_code_ranges.append((image_base + rva, image_base + rva + sz))

    iat_va_to_symbol: dict[int, str] = {}
    if DIR_IMPORT < len(data_dirs) and data_dirs[DIR_IMPORT][0] != 0:
        imp_rva = data_dirs[DIR_IMPORT][0]
        imp_off = _rva_to_offset(imp_rva, sections, len(data))
        if imp_off is not None:
            ptr_step = 8 if is_pe32_plus else 4
            ptr_fmt = '<Q' if is_pe32_plus else '<I'
            ord_flag = (1 << 63) if is_pe32_plus else (1 << 31)
            for idx in range(4096):
                pos = imp_off + idx * 20
                if pos + 20 > len(data):
                    break
                orig_first, _ts, _fwd, name_rva, first_thunk = struct.unpack_from('<IIIII', data, pos)
                if orig_first == 0 and name_rva == 0 and first_thunk == 0:
                    non_code_ranges.append((image_base + imp_rva, image_base + imp_rva + (idx + 1) * 20))
                    break
                if name_rva:
                    dll_cstr = _read_cstr_with_len(data, _rva_to_offset(name_rva, sections, len(data)))
                    if dll_cstr is not None:
                        non_code_ranges.append((image_base + name_rva, image_base + name_rva + dll_cstr[1]))
                thunk_rva = orig_first if orig_first != 0 else first_thunk
                thunk_off = _rva_to_offset(thunk_rva, sections, len(data)) if thunk_rva else None
                if thunk_off is None:
                    continue
                t_idx = 0
                while t_idx < 65536 and thunk_off + (t_idx + 1) * ptr_step <= len(data):
                    val = struct.unpack_from(ptr_fmt, data, thunk_off + t_idx * ptr_step)[0]
                    if val == 0:
                        t_idx += 1
                        break
                    if not (val & ord_flag):
                        hn_rva = val
                        hn_off = _rva_to_offset(hn_rva, sections, len(data))
                        if hn_off is not None and hn_off + 2 < len(data):
                            sym_cstr = _read_cstr_with_len(data, hn_off + 2)
                            if sym_cstr is not None:
                                sym_name, sym_len = sym_cstr
                                non_code_ranges.append((image_base + hn_rva, image_base + hn_rva + 2 + sym_len))
                                if first_thunk:
                                    iat_va_to_symbol[image_base + first_thunk + t_idx * ptr_step] = sym_name
                    t_idx += 1
                non_code_ranges.append((image_base + thunk_rva, image_base + thunk_rva + t_idx * ptr_step))
                if first_thunk:
                    non_code_ranges.append((image_base + first_thunk, image_base + first_thunk + t_idx * ptr_step))

    exports_va_to_symbol: dict[int, str] = {}
    if DIR_EXPORT < len(data_dirs) and data_dirs[DIR_EXPORT][0] != 0:
        exp_rva = data_dirs[DIR_EXPORT][0]
        exp_off = _rva_to_offset(exp_rva, sections, len(data))
        if exp_off is not None and exp_off + 40 <= len(data):
            num_funcs, num_names, funcs_rva, names_rva, ords_rva = struct.unpack_from('<IIIII', data, exp_off + 20)
            funcs_off = _rva_to_offset(funcs_rva, sections, len(data))
            names_off = _rva_to_offset(names_rva, sections, len(data))
            ords_off = _rva_to_offset(ords_rva, sections, len(data))
            if funcs_off is not None and names_off is not None and ords_off is not None:
                for idx in range(min(num_names, 65536)):
                    if names_off + (idx + 1) * 4 > len(data) or ords_off + (idx + 1) * 2 > len(data):
                        break
                    n_rva = struct.unpack_from('<I', data, names_off + idx * 4)[0]
                    ord_idx = struct.unpack_from('<H', data, ords_off + idx * 2)[0]
                    if ord_idx >= num_funcs or funcs_off + (ord_idx + 1) * 4 > len(data):
                        continue
                    f_rva = struct.unpack_from('<I', data, funcs_off + ord_idx * 4)[0]
                    cstr = _read_cstr_with_len(data, _rva_to_offset(n_rva, sections, len(data)))
                    if cstr is not None and f_rva:
                        exports_va_to_symbol[image_base + f_rva] = cstr[0]

    return PEImageInfo(
        arch=arch,
        is_pe32_plus=is_pe32_plus,
        image_base=image_base,
        entry_point_va=entry_va,
        sections=sections,
        data_dirs=data_dirs,
        iat_va_to_symbol=iat_va_to_symbol,
        exports_va_to_symbol=exports_va_to_symbol,
        non_code_va_ranges=_merge_ranges(non_code_ranges),
    )


def find_llvm_tool(tool_name: str, override: str | None = None) -> str | None:
    """Locate llvm-readobj or llvm-objdump across PATH, Homebrew LLVM, and Xcode."""
    if override:
        p = Path(override)
        if p.is_file():
            return str(p)
        resolved = shutil.which(override)
        if resolved:
            return resolved
        raise KernelStackAuditError(f'Configured tool not found: {override}')

    direct = shutil.which(tool_name)
    if direct:
        return direct

    candidate_dirs: list[Path] = [
        Path('/opt/homebrew/opt/llvm/bin'),
        Path('/opt/homebrew/opt/llvm@15/bin'),
        Path('/usr/local/opt/llvm/bin'),
        Path('/usr/local/opt/llvm@15/bin'),
    ]
    for opt_root in (Path('/opt/homebrew/opt'), Path('/usr/local/opt')):
        if opt_root.is_dir():
            for child in sorted(opt_root.glob('llvm@*'), reverse=True):
                candidate_dirs.append(child / 'bin')

    seen: set[Path] = set()
    for d in candidate_dirs:
        if d in seen:
            continue
        seen.add(d)
        cand = d / tool_name
        if cand.is_file():
            return str(cand)

    if tool_name == 'llvm-objdump':
        if Path('/usr/bin/objdump').is_file():
            return '/usr/bin/objdump'
        xcrun = shutil.which('xcrun')
        if xcrun:
            proc = subprocess.run([xcrun, '-f', 'objdump'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.strip()
        objdump = shutil.which('objdump')
        if objdump:
            return objdump

    return None


def parse_x64_unwind_text(text: str) -> dict[int, FunctionStackInfo]:
    """Parse `llvm-readobj --unwind` output into per-function x64 stack frames."""
    funcs: dict[int, FunctionStackInfo] = {}
    depth = 0
    rf_depth: int | None = None
    in_chained_depth: int | None = None
    cur: FunctionStackInfo | None = None

    for raw_line in text.splitlines():
        s = raw_line.strip()
        if not s:
            continue

        if s.startswith('RuntimeFunction {'):
            rf_depth = depth
            in_chained_depth = None
            cur = FunctionStackInfo(start_va=0, end_va=0, name='', ret_addr_bytes=8)

        if cur is not None:
            if s.startswith('ChainedUnwindInfo {'):
                in_chained_depth = depth
            elif in_chained_depth is not None:
                if s.startswith('StartAddress:'):
                    m = re.search(r'0x([0-9A-Fa-f]+)', s)
                    if m:
                        cur.chained_parent_va = int(m.group(1), 16)
            else:
                if s.startswith('StartAddress:') and cur.start_va == 0:
                    m = re.search(r'0x([0-9A-Fa-f]+)', s)
                    if m:
                        cur.start_va = int(m.group(1), 16)
                        cur.name = f'0x{cur.start_va:x}'
                elif s.startswith('EndAddress:') and cur.end_va == 0:
                    m = re.search(r'0x([0-9A-Fa-f]+)', s)
                    if m:
                        cur.end_va = int(m.group(1), 16)
                elif s.startswith('FrameRegister:'):
                    val = s.split(':', 1)[1].strip()
                    if val and val != '-':
                        cur.has_frame_pointer = True
                elif 'ALLOC_SMALL' in s or 'ALLOC_LARGE' in s:
                    m = re.search(r'size=(\d+|0x[0-9A-Fa-f]+)', s)
                    if m:
                        cur.alloc_bytes += int(m.group(1), 0)
                elif 'PUSH_NONVOL' in s:
                    cur.saved_regs_bytes += 8
                elif 'SET_FPREG' in s:
                    cur.has_frame_pointer = True
                elif 'PUSH_MACHFRAME' in s:
                    if re.search(r'error|code=1|err=1', s, re.IGNORECASE):
                        cur.machframe_bytes += 48
                    else:
                        cur.machframe_bytes += 40

        depth += s.count('{') - s.count('}')
        if in_chained_depth is not None and depth <= in_chained_depth:
            in_chained_depth = None
        if cur is not None and rf_depth is not None and depth <= rf_depth:
            if cur.start_va != 0 and cur.end_va > cur.start_va:
                funcs[cur.start_va] = cur
            cur = None
            rf_depth = None

    _resolve_chained_unwind_frames(funcs)
    return funcs


def _resolve_chained_unwind_frames(funcs: dict[int, FunctionStackInfo]) -> None:
    resolved: dict[int, tuple[int, int, int]] = {}

    def totals(va: int, visiting: set[int]) -> tuple[int, int, int]:
        if va in resolved:
            return resolved[va]
        fn = funcs[va]
        alloc = fn.alloc_bytes
        saved = fn.saved_regs_bytes
        mach = fn.machframe_bytes
        parent = fn.chained_parent_va
        if parent is not None and parent in funcs and parent not in visiting:
            visiting.add(va)
            p_alloc, p_saved, p_mach = totals(parent, visiting)
            visiting.remove(va)
            alloc += p_alloc
            saved += p_saved
            mach += p_mach
        resolved[va] = (alloc, saved, mach)
        return alloc, saved, mach

    for va in list(funcs.keys()):
        alloc, saved, mach = totals(va, set())
        fn = funcs[va]
        fn.alloc_bytes = alloc
        fn.saved_regs_bytes = saved
        fn.machframe_bytes = mach


def parse_pe_x64_unwind_fallback(data: bytes, pe: PEImageInfo) -> dict[int, FunctionStackInfo]:
    """Pure-Python PE32+ `.pdata` + `UNWIND_INFO` fallback parser when `llvm-readobj` is absent."""
    if not pe.is_pe32_plus:
        raise KernelStackAuditError('x64 unwind fallback requires a PE32+ image')
    if DIR_EXCEPTION >= len(pe.data_dirs):
        return {}
    exc_rva, exc_size = pe.data_dirs[DIR_EXCEPTION]
    if exc_rva == 0 or exc_size == 0:
        return {}
    exc_off = _rva_to_offset(exc_rva, pe.sections, len(data))
    if exc_off is None:
        raise KernelStackAuditError(f'Unmappable .pdata exception directory RVA 0x{exc_rva:x}')

    funcs: dict[int, FunctionStackInfo] = {}
    count = exc_size // 12
    for idx in range(count):
        pos = exc_off + idx * 12
        if pos + 12 > len(data):
            break
        begin_rva, end_rva, unwind_rva = struct.unpack_from('<III', data, pos)
        if begin_rva == 0 and end_rva == 0 and unwind_rva == 0:
            break
        if end_rva <= begin_rva:
            continue
        start_va = pe.image_base + begin_rva
        end_va = pe.image_base + end_rva
        fn = FunctionStackInfo(start_va=start_va, end_va=end_va, name=f'0x{start_va:x}', ret_addr_bytes=8)

        uw_off = _rva_to_offset(unwind_rva, pe.sections, len(data))
        if uw_off is not None and uw_off + 4 <= len(data):
            ver_flags, _prolog_sz, code_count, frame_reg_off = struct.unpack_from('<BBBB', data, uw_off)
            flags = (ver_flags >> 3) & 0x1F
            if (frame_reg_off & 0x0F) != 0:
                fn.has_frame_pointer = True

            codes_off = uw_off + 4
            i = 0
            while i < code_count and codes_off + (i + 1) * 2 <= len(data):
                _code_off, op_info_byte = struct.unpack_from('<BB', data, codes_off + i * 2)
                op = op_info_byte & 0x0F
                info = (op_info_byte >> 4) & 0x0F
                if op == UWOP_PUSH_NONVOL:
                    fn.saved_regs_bytes += 8
                    i += 1
                elif op == UWOP_ALLOC_LARGE:
                    if info == 0:
                        if codes_off + (i + 2) * 2 <= len(data):
                            fn.alloc_bytes += struct.unpack_from('<H', data, codes_off + (i + 1) * 2)[0] * 8
                        i += 2
                    else:
                        if codes_off + (i + 3) * 2 <= len(data):
                            fn.alloc_bytes += struct.unpack_from('<I', data, codes_off + (i + 1) * 2)[0]
                        i += 3
                elif op == UWOP_ALLOC_SMALL:
                    fn.alloc_bytes += info * 8 + 8
                    i += 1
                elif op == UWOP_SET_FPREG:
                    fn.has_frame_pointer = True
                    i += 1
                elif op in (UWOP_SAVE_NONVOL, UWOP_SAVE_XMM128):
                    i += 2
                elif op in (UWOP_SAVE_NONVOL_FAR, UWOP_SAVE_XMM128_FAR):
                    i += 3
                elif op == UWOP_PUSH_MACHFRAME:
                    fn.machframe_bytes += 48 if info else 40
                    i += 1
                elif op == UWOP_EPILOG:
                    i += 1
                elif op == UWOP_SPARE_CODE:
                    i += 2
                else:
                    i += 1

            if flags & UNW_FLAG_CHAININFO:
                aligned_codes = code_count + (code_count & 1)
                chain_off = codes_off + aligned_codes * 2
                if chain_off + 12 <= len(data):
                    ch_begin, _ch_end, _ch_uw = struct.unpack_from('<III', data, chain_off)
                    if ch_begin:
                        fn.chained_parent_va = pe.image_base + ch_begin

        funcs[start_va] = fn

    _resolve_chained_unwind_frames(funcs)
    return funcs


_SECTION_HEADER_RE = re.compile(r'^Disassembly of section\s+([^:]+):')
_INSN_LINE_RE = re.compile(
    r'^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{2}\s+)+\s*([a-zA-Z0-9_.]+)(?:\s+(.*))?$'
)
_COMMENT_VA_RE = re.compile(r'#\s*0x([0-9a-fA-F]+)')
_HEX_TARGET_RE = re.compile(r'^(?:0x)?([0-9a-fA-F]+)(?:\s|<|$)')
_ABS_MEM_VA_RE = re.compile(r'\[\s*0x([0-9a-fA-F]+)\s*\]')


def parse_objdump_disassembly(text: str) -> list[DisasmInstruction]:
    """Parse `llvm-objdump -d --x86-asm-syntax=intel` output into instructions."""
    insns: list[DisasmInstruction] = []
    current_section = ''
    for line in text.splitlines():
        sec_m = _SECTION_HEADER_RE.match(line)
        if sec_m:
            current_section = sec_m.group(1).strip()
            continue
        m = _INSN_LINE_RE.match(line)
        if not m:
            continue
        va = int(m.group(1), 16)
        mnemonic = m.group(2).lower()
        rest = (m.group(3) or '').strip()
        comment_va: int | None = None
        if '#' in rest:
            ops_part, comment_part = rest.split('#', 1)
            cm = _COMMENT_VA_RE.search('#' + comment_part)
            if cm:
                comment_va = int(cm.group(1), 16)
            operands = ops_part.strip()
        else:
            operands = rest
        insns.append(DisasmInstruction(va=va, mnemonic=mnemonic, operands=operands, comment_va=comment_va, section=current_section))
    return insns


_MAP_PREF_BASE_RE = re.compile(r'Preferred load address is\s+([0-9a-fA-F]+)')
_MAP_SECTION_RE = re.compile(r'^\s*([0-9a-fA-F]{4}):([0-9a-fA-F]{8})\s+([0-9a-fA-F]+)H\s+(\S+)\s+(\S+)\s*$')
_MAP_SYMBOL_RE = re.compile(
    r'^\s*([0-9a-fA-F]{4}):([0-9a-fA-F]{8})\s+(\S+)\s+([0-9a-fA-F]{8,16})\s*(.*)$'
)


def parse_msvc_map(text: str, image_base: int | None = None) -> MSVCMapInfo:
    """Parse an MSVC linker `/MAP` file for code section lengths and symbol boundaries."""
    preferred_base: int | None = None
    code_sections: dict[int, tuple[str, int]] = {}
    symbols: list[MapSymbol] = []

    for line in text.splitlines():
        pm = _MAP_PREF_BASE_RE.search(line)
        if pm:
            preferred_base = int(pm.group(1), 16)
            continue

        sm = _MAP_SECTION_RE.match(line)
        if sm:
            sec_idx = int(sm.group(1), 16)
            sec_off = int(sm.group(2), 16)
            sec_len = int(sm.group(3), 16)
            sec_name = sm.group(4)
            sec_class = sm.group(5).upper()
            if sec_class == 'CODE' and sec_off == 0:
                code_sections[sec_idx] = (sec_name, sec_len)
            continue

        sym_m = _MAP_SYMBOL_RE.match(line)
        if sym_m:
            sec_idx = int(sym_m.group(1), 16)
            offset = int(sym_m.group(2), 16)
            name = sym_m.group(3)
            va = int(sym_m.group(4), 16)
            tail = sym_m.group(5).strip()
            if name == '___ImageBase' and preferred_base is None:
                preferred_base = va
            if sec_idx == 0:
                continue
            tokens = tail.split()
            is_func = bool(tokens and tokens[0] == 'f')
            symbols.append(MapSymbol(section_idx=sec_idx, offset=offset, name=name, va=va, is_function=is_func))

    if image_base is not None and preferred_base is not None and image_base != preferred_base:
        delta = image_base - preferred_base
        symbols = [
            MapSymbol(s.section_idx, s.offset, s.name, s.va + delta, s.is_function)
            for s in symbols
        ]

    return MSVCMapInfo(
        preferred_base=preferred_base,
        code_sections=code_sections,
        symbols=tuple(symbols),
    )


def _in_ranges(va: int, ranges: tuple[tuple[int, int], ...]) -> bool:
    for a, b in ranges:
        if va < a:
            return False
        if a <= va < b:
            return True
    return False


def _detect_chkstk_thunks(
    insns: list[DisasmInstruction],
    iat_va_to_symbol: dict[int, str],
    extra_named_vas: dict[int, str] | None = None,
) -> set[int]:
    """Identify VAs of `_chkstk` / `_alloca_probe*` jump thunks or helpers."""
    chkstk_iat_vas = {va for va, sym in iat_va_to_symbol.items() if is_chkstk_symbol(sym)}
    thunks: set[int] = set()
    if extra_named_vas:
        for va, sym in extra_named_vas.items():
            if is_chkstk_symbol(sym):
                thunks.add(va)

    for insn in insns:
        if insn.mnemonic != 'jmp':
            continue
        if insn.comment_va is not None and insn.comment_va in chkstk_iat_vas:
            thunks.add(insn.va)
            continue
        mm = _ABS_MEM_VA_RE.search(insn.operands)
        if mm and int(mm.group(1), 16) in chkstk_iat_vas:
            thunks.add(insn.va)
    return thunks


def _detect_all_iat_thunks(
    insns: list[DisasmInstruction],
    iat_va_to_symbol: dict[int, str],
) -> set[int]:
    iat_vas = set(iat_va_to_symbol.keys())
    thunks: set[int] = set()
    for insn in insns:
        if insn.mnemonic != 'jmp':
            continue
        if insn.comment_va is not None and insn.comment_va in iat_vas:
            thunks.add(insn.va)
            continue
        mm = _ABS_MEM_VA_RE.search(insn.operands)
        if mm and int(mm.group(1), 16) in iat_vas:
            thunks.add(insn.va)
    return thunks


def _extract_direct_target(operands: str) -> int | None:
    if '[' in operands or 'ptr' in operands:
        return None
    m = _HEX_TARGET_RE.match(operands.strip())
    if not m:
        return None
    return int(m.group(1), 16)


def _extract_mov_eax_imm(insn: DisasmInstruction) -> int | None:
    if insn.mnemonic == 'mov':
        m = re.match(r'^(?:eax|rax),\s*(0x[0-9a-fA-F]+|\d+)$', insn.operands.strip(), re.IGNORECASE)
        if m:
            return int(m.group(1), 0)
    elif insn.mnemonic == 'xor':
        if re.match(r'^(?:eax,\s*eax|rax,\s*rax)$', insn.operands.strip(), re.IGNORECASE):
            return 0
    return None


def _modifies_eax(insn: DisasmInstruction) -> bool:
    if insn.mnemonic in ('call', 'cpuid', 'rdtsc', 'mul', 'imul', 'div', 'idiv', 'cbw', 'cwde', 'cdq', 'cqo'):
        return True
    dest = insn.operands.split(',', 1)[0].strip().lower()
    return dest in ('rax', 'eax', 'ax', 'al', 'ah')


def _parse_int_literal(token: str) -> int | None:
    t = token.strip()
    if re.match(r'^-?(?:0x[0-9a-fA-F]+|\d+)$', t):
        return int(t, 0)
    return None


def _alignment_slack_from_mask(mask_val: int, bits: int = 32) -> int | None:
    """Convert `and esp, -16` / `and esp, 0xfffffff0` into max alignment slack (15)."""
    unsigned = mask_val & ((1 << bits) - 1)
    neg = ((1 << bits) - unsigned) & ((1 << bits) - 1)
    if neg in (4, 8, 16, 32, 64, 128):
        return neg - 1
    return None


def analyze_x64_callgraph_and_dynamic(
    funcs: dict[int, FunctionStackInfo],
    insns: list[DisasmInstruction],
    iat_va_to_symbol: dict[int, str],
    extra_named_vas: dict[int, str] | None = None,
) -> list[str]:
    """Populate x64 direct call edges and scan for dynamic stack allocations."""
    warnings: list[str] = []
    chkstk_thunks = _detect_chkstk_thunks(insns, iat_va_to_symbol, extra_named_vas)
    chkstk_iat_vas = {va for va, sym in iat_va_to_symbol.items() if is_chkstk_symbol(sym)}

    intervals = sorted((fn.start_va, fn.end_va, fn.start_va) for fn in funcs.values())
    starts = [x[0] for x in intervals]

    def find_owner(va: int) -> int | None:
        idx = bisect.bisect_right(starts, va) - 1
        if idx >= 0 and intervals[idx][0] <= va < intervals[idx][1]:
            return intervals[idx][2]
        return None

    # Track per-function constant rax/eax for MSVC static `__chkstk` probe detection.
    cur_owner: int | None = None
    last_eax_imm: int | None = None
    just_called_static_chkstk = False

    for insn in insns:
        owner = find_owner(insn.va)
        if owner != cur_owner:
            cur_owner = owner
            last_eax_imm = None
            just_called_static_chkstk = False
        if owner is None:
            continue

        fn = funcs[owner]
        mnem = insn.mnemonic
        ops = insn.operands

        if mnem == 'call':
            target = _extract_direct_target(ops)
            is_chkstk_call = (
                (target is not None and target in chkstk_thunks)
                or (insn.comment_va is not None and insn.comment_va in chkstk_iat_vas)
            )
            if is_chkstk_call:
                if last_eax_imm is not None:
                    just_called_static_chkstk = True
                else:
                    reason = f'dynamic __chkstk call at 0x{insn.va:x} without constant rax/eax'
                    fn.dynamic_stack = True
                    fn.dynamic_reasons.append(reason)
                    warnings.append(f'dynamic_stack_allocation: {fn.name}: {reason}')
                    just_called_static_chkstk = False
                continue

            just_called_static_chkstk = False
            last_eax_imm = None
            if target is not None:
                if target in funcs and target not in chkstk_thunks:
                    fn.direct_callees.add(target)
            else:
                if insn.comment_va is None or insn.comment_va not in iat_va_to_symbol:
                    fn.indirect_calls += 1
            continue

        if mnem == 'sub':
            parts = [p.strip() for p in ops.split(',', 1)]
            if len(parts) == 2 and parts[0].lower() == 'rsp':
                imm = _parse_int_literal(parts[1])
                if imm is None:
                    if just_called_static_chkstk and parts[1].lower() in ('rax', 'eax'):
                        just_called_static_chkstk = False
                    else:
                        reason = f'dynamic stack subtraction `sub {ops}` at 0x{insn.va:x}'
                        fn.dynamic_stack = True
                        fn.dynamic_reasons.append(reason)
                        warnings.append(f'dynamic_stack_allocation: {fn.name}: {reason}')
                else:
                    just_called_static_chkstk = False
            continue

        just_called_static_chkstk = False
        imm_val = _extract_mov_eax_imm(insn)
        if imm_val is not None:
            last_eax_imm = imm_val
        elif mnem in X86_BRANCH_MNEMONICS or mnem in X86_TERMINATOR_MNEMONICS or _modifies_eax(insn):
            last_eax_imm = None

    return warnings


def _build_x86_functions_from_map(
    pe: PEImageInfo,
    map_info: MSVCMapInfo,
) -> dict[int, FunctionStackInfo]:
    sec_va_ranges: list[tuple[int, int]] = [
        (pe.image_base + s.virtual_address, pe.image_base + s.virtual_address + s.virtual_size)
        for s in pe.sections
        if s.is_executable
    ]
    code_sec_indices = set(map_info.code_sections.keys())
    syms_by_sec: dict[int, list[MapSymbol]] = defaultdict(list)
    for sym in map_info.symbols:
        if code_sec_indices and sym.section_idx not in code_sec_indices:
            continue
        if any(a <= sym.va < b for a, b in sec_va_ranges):
            syms_by_sec[sym.section_idx].append(sym)

    funcs: dict[int, FunctionStackInfo] = {}
    for sec_idx, sym_list in syms_by_sec.items():
        sym_list.sort(key=lambda s: s.va)
        for i, sym in enumerate(sym_list):
            if not sym.is_function or is_chkstk_symbol(sym.name):
                continue
            sec_end = None
            for a, b in sec_va_ranges:
                if a <= sym.va < b:
                    sec_end = b
                    break
            if sec_end is None:
                continue
            end_va = sec_end
            for nxt in sym_list[i + 1:]:
                if nxt.va > sym.va:
                    end_va = min(end_va, nxt.va)
                    break
            if end_va > sym.va:
                funcs[sym.va] = FunctionStackInfo(
                    start_va=sym.va,
                    end_va=end_va,
                    name=sym.name,
                    ret_addr_bytes=4,
                )
    return funcs


def _discover_x86_functions_heuristic(
    pe: PEImageInfo,
    insns: list[DisasmInstruction],
    iat_thunks: set[int],
    chkstk_thunks: set[int],
) -> dict[int, FunctionStackInfo]:
    """Heuristic x86 function boundary recovery when no MSVC `.map` file is supplied."""
    exec_ranges = [
        (pe.image_base + s.virtual_address, pe.image_base + s.virtual_address + s.virtual_size)
        for s in pe.sections
        if s.is_executable
    ]
    code_insns = [
        insn for insn in insns
        if any(a <= insn.va < b for a, b in exec_ranges)
        and not _in_ranges(insn.va, pe.non_code_va_ranges)
    ]
    if not code_insns:
        return {}

    insn_va_set = {insn.va for insn in code_insns}
    candidates: dict[int, str] = {}

    if pe.entry_point_va in insn_va_set and pe.entry_point_va not in iat_thunks:
        candidates[pe.entry_point_va] = f'EntryPoint@0x{pe.entry_point_va:x}'
    for exp_va, exp_name in pe.exports_va_to_symbol.items():
        if exp_va in insn_va_set and exp_va not in iat_thunks:
            candidates[exp_va] = exp_name

    # Direct call targets inside executable code are strong function starts.
    for insn in code_insns:
        if insn.mnemonic == 'call':
            target = _extract_direct_target(insn.operands)
            if (
                target is not None
                and target in insn_va_set
                and target not in iat_thunks
                and target not in chkstk_thunks
            ):
                candidates.setdefault(target, f'sub_0x{target:x}')

    # Standard MSVC/x86 prologues at section start or right after a terminator.
    def is_ebp_frame_prologue(idx: int) -> int | None:
        if idx + 1 < len(code_insns):
            a, b = code_insns[idx], code_insns[idx + 1]
            if a.section == b.section and a.mnemonic == 'push' and a.operands.lower() == 'ebp':
                if b.mnemonic == 'mov' and re.match(r'^ebp,\s*esp$', b.operands, re.IGNORECASE):
                    return a.va
        if idx + 2 < len(code_insns):
            a, b, c = code_insns[idx], code_insns[idx + 1], code_insns[idx + 2]
            if (
                a.section == b.section == c.section
                and a.mnemonic == 'mov'
                and re.match(r'^edi,\s*edi$', a.operands, re.IGNORECASE)
                and b.mnemonic == 'push'
                and b.operands.lower() == 'ebp'
                and c.mnemonic == 'mov'
                and re.match(r'^ebp,\s*esp$', c.operands, re.IGNORECASE)
            ):
                return a.va
        return None

    def _looks_like_string_or_data(start_idx: int) -> bool:
        sec = code_insns[start_idx].section
        for k in range(start_idx, min(len(code_insns), start_idx + 8)):
            if code_insns[k].section != sec:
                break
            if code_insns[k].mnemonic in X86_NON_COMPILER_MNEMONICS:
                return True
        return False

    prev_was_term = True
    prev_sec = ''
    for idx, insn in enumerate(code_insns):
        if insn.section != prev_sec:
            prev_was_term = True
            prev_sec = insn.section
        if prev_was_term and insn.va not in iat_thunks and insn.va not in chkstk_thunks:
            pro_va = is_ebp_frame_prologue(idx)
            if pro_va is not None:
                candidates.setdefault(pro_va, f'sub_0x{pro_va:x}')
            elif not _looks_like_string_or_data(idx):
                if insn.mnemonic == 'sub' and re.match(r'^esp,\s*(?:0x[0-9a-fA-F]+|\d+)$', insn.operands, re.IGNORECASE):
                    candidates.setdefault(insn.va, f'sub_0x{insn.va:x}')
                elif insn.mnemonic == 'enter':
                    candidates.setdefault(insn.va, f'sub_0x{insn.va:x}')
                elif insn.mnemonic == 'push' and insn.operands.lower() in X86_CALLEE_SAVED_REGS:
                    candidates.setdefault(insn.va, f'sub_0x{insn.va:x}')
        if insn.mnemonic in X86_TERMINATOR_MNEMONICS:
            prev_was_term = True
        elif insn.mnemonic != 'nop':
            prev_was_term = False

    # Also ensure every `sub esp, ...` or `_chkstk` call site has an owning candidate.
    sorted_starts = sorted(candidates.keys())
    for idx, insn in enumerate(code_insns):
        is_stack_site = (
            (insn.mnemonic == 'sub' and insn.operands.lower().startswith('esp,') and not _looks_like_string_or_data(idx))
            or (insn.mnemonic == 'call' and _extract_direct_target(insn.operands) in chkstk_thunks)
        )
        if not is_stack_site:
            continue
        pos = bisect.bisect_right(sorted_starts, insn.va) - 1
        if pos >= 0:
            # Verify no section boundary or IAT thunk lies between candidate and stack site.
            cand_va = sorted_starts[pos]
            same_sec = False
            for a, b in exec_ranges:
                if a <= cand_va < b and a <= insn.va < b:
                    same_sec = True
                    break
            if same_sec:
                continue
        # Walk backwards to nearest post-terminator boundary in the same section.
        back = idx
        while back > 0 and code_insns[back - 1].section == insn.section:
            if code_insns[back - 1].mnemonic in X86_TERMINATOR_MNEMONICS:
                break
            back -= 1
        start_va = code_insns[back].va
        if start_va not in iat_thunks:
            candidates.setdefault(start_va, f'sub_0x{start_va:x}')
            sorted_starts = sorted(candidates.keys())

    # Build [start, end) intervals capped by next function start, IAT thunks, non-code ranges, or section end.
    stop_points = sorted(set(candidates.keys()) | iat_thunks | chkstk_thunks | {a for a, _ in pe.non_code_va_ranges})
    funcs: dict[int, FunctionStackInfo] = {}
    for start_va in sorted(candidates.keys()):
        sec_end = None
        for a, b in exec_ranges:
            if a <= start_va < b:
                sec_end = b
                break
        if sec_end is None:
            continue
        next_idx = bisect.bisect_right(stop_points, start_va)
        end_va = min(sec_end, stop_points[next_idx]) if next_idx < len(stop_points) else sec_end
        if end_va > start_va:
            funcs[start_va] = FunctionStackInfo(
                start_va=start_va,
                end_va=end_va,
                name=candidates[start_va],
                ret_addr_bytes=4,
            )
    return funcs


def _trim_x86_heuristic_tail(
    fn_insns: list[DisasmInstruction],
    start_va: int,
    end_va: int,
) -> list[DisasmInstruction]:
    """Stop heuristic x86 scan after an unconditional terminator with no forward branch past it.

    MSVC merges read-only string literals at the end of `.text` and `PAGE`. Without a `.map`
    file, linear disassembly past the final `ret`/`jmp` of the last function in a section
    would decode ASCII strings as bogus instructions.
    """
    max_forward_target = start_va
    trimmed: list[DisasmInstruction] = []
    for insn in fn_insns:
        mnem = insn.mnemonic
        if mnem in X86_NON_COMPILER_MNEMONICS:
            break
        trimmed.append(insn)
        if mnem in X86_BRANCH_MNEMONICS:
            target = _extract_direct_target(insn.operands)
            if target is not None and start_va <= target < end_va and target > max_forward_target:
                max_forward_target = target
        if mnem in X86_TERMINATOR_MNEMONICS and insn.va >= max_forward_target:
            break
    return trimmed


def analyze_x86_frames_and_callgraph(
    funcs: dict[int, FunctionStackInfo],
    insns: list[DisasmInstruction],
    iat_va_to_symbol: dict[int, str],
    chkstk_thunks: set[int],
    *,
    heuristic_boundaries: bool = False,
) -> list[str]:
    """Measure x86 function stack frames from disassembly and build direct call graph."""
    warnings: list[str] = []
    chkstk_iat_vas = {va for va, sym in iat_va_to_symbol.items() if is_chkstk_symbol(sym)}

    intervals = sorted((fn.start_va, fn.end_va, fn.start_va) for fn in funcs.values())
    starts = [x[0] for x in intervals]
    insns_by_func: dict[int, list[DisasmInstruction]] = defaultdict(list)

    for insn in insns:
        idx = bisect.bisect_right(starts, insn.va) - 1
        if idx >= 0 and intervals[idx][0] <= insn.va < intervals[idx][1]:
            insns_by_func[intervals[idx][2]].append(insn)

    for va, fn in funcs.items():
        fn_insns = insns_by_func.get(va, [])
        if heuristic_boundaries and fn_insns:
            fn_insns = _trim_x86_heuristic_tail(fn_insns, fn.start_va, fn.end_va)
        seen_call = False
        seen_branch = False
        saved_regs: set[str] = set()
        saved_bytes = 0
        cur_local_alloc = 0
        peak_local_alloc = 0
        align_slack = 0
        pending_arg_bytes = 0
        peak_arg_bytes = 0
        last_eax_imm: int | None = None

        for insn in fn_insns:
            mnem = insn.mnemonic
            ops = insn.operands.strip()
            ops_low = ops.lower()

            if mnem == 'enter':
                parts = [p.strip() for p in ops.split(',')]
                imm = _parse_int_literal(parts[0]) if parts else None
                nest = _parse_int_literal(parts[1]) if len(parts) > 1 else 0
                if imm is not None and nest is not None and 0 <= nest <= 31:
                    fn.has_frame_pointer = True
                    cur_local_alloc += 4 + imm + 4 * nest
                    peak_local_alloc = max(peak_local_alloc, cur_local_alloc)
                else:
                    reason = f'unparseable enter `{ops}` at 0x{insn.va:x}'
                    fn.dynamic_stack = True
                    fn.dynamic_reasons.append(reason)
                    warnings.append(f'dynamic_stack_allocation: {fn.name}: {reason}')
                last_eax_imm = None
                continue

            if mnem == 'mov':
                if re.match(r'^ebp,\s*esp$', ops_low):
                    fn.has_frame_pointer = True
                    last_eax_imm = None
                    continue
                if re.match(r'^esp,\s*ebp$', ops_low):
                    # Epilog restore.
                    cur_local_alloc = 0
                    pending_arg_bytes = 0
                    last_eax_imm = None
                    continue
                if ops_low.startswith('esp,'):
                    reason = f'dynamic stack pointer write `mov {ops}` at 0x{insn.va:x}'
                    fn.dynamic_stack = True
                    fn.dynamic_reasons.append(reason)
                    warnings.append(f'dynamic_stack_allocation: {fn.name}: {reason}')
                    last_eax_imm = None
                    continue

            if mnem == 'sub':
                parts = [p.strip() for p in ops.split(',', 1)]
                if len(parts) == 2 and parts[0].lower() == 'esp':
                    imm = _parse_int_literal(parts[1])
                    if imm is not None and imm >= 0:
                        cur_local_alloc += imm
                        peak_local_alloc = max(peak_local_alloc, cur_local_alloc)
                    else:
                        reason = f'dynamic stack subtraction `sub {ops}` at 0x{insn.va:x}'
                        fn.dynamic_stack = True
                        fn.dynamic_reasons.append(reason)
                        warnings.append(f'dynamic_stack_allocation: {fn.name}: {reason}')
                    last_eax_imm = None
                    continue

            if mnem == 'add':
                parts = [p.strip() for p in ops.split(',', 1)]
                if len(parts) == 2 and parts[0].lower() == 'esp':
                    imm = _parse_int_literal(parts[1])
                    if imm is not None:
                        if imm >= 0:
                            if pending_arg_bytes > 0:
                                consume = min(pending_arg_bytes, imm)
                                pending_arg_bytes -= consume
                                imm -= consume
                            if imm > 0:
                                cur_local_alloc = max(0, cur_local_alloc - imm)
                        else:
                            cur_local_alloc += -imm
                            peak_local_alloc = max(peak_local_alloc, cur_local_alloc)
                    else:
                        reason = f'dynamic stack adjustment `add {ops}` at 0x{insn.va:x}'
                        fn.dynamic_stack = True
                        fn.dynamic_reasons.append(reason)
                        warnings.append(f'dynamic_stack_allocation: {fn.name}: {reason}')
                    last_eax_imm = None
                    continue

            if mnem == 'and':
                parts = [p.strip() for p in ops.split(',', 1)]
                if len(parts) == 2 and parts[0].lower() == 'esp':
                    imm = _parse_int_literal(parts[1])
                    slack = _alignment_slack_from_mask(imm, bits=32) if imm is not None else None
                    if slack is not None:
                        align_slack = max(align_slack, slack)
                    else:
                        reason = f'non-standard stack mask `and {ops}` at 0x{insn.va:x}'
                        fn.dynamic_stack = True
                        fn.dynamic_reasons.append(reason)
                        warnings.append(f'dynamic_stack_allocation: {fn.name}: {reason}')
                    last_eax_imm = None
                    continue

            if mnem == 'push':
                if not seen_call and not seen_branch and ops_low in X86_CALLEE_SAVED_REGS and ops_low not in saved_regs:
                    saved_regs.add(ops_low)
                    saved_bytes += 4
                else:
                    pending_arg_bytes += 4
                    peak_arg_bytes = max(peak_arg_bytes, pending_arg_bytes)
                continue

            if mnem == 'pushad':
                saved_bytes += 32
                continue
            if mnem == 'pushfd':
                pending_arg_bytes += 4
                peak_arg_bytes = max(peak_arg_bytes, pending_arg_bytes)
                continue
            if mnem == 'pop':
                if pending_arg_bytes >= 4:
                    pending_arg_bytes -= 4
                continue
            if mnem == 'leave':
                pending_arg_bytes = 0
                cur_local_alloc = 0
                last_eax_imm = None
                continue

            if mnem == 'call':
                target = _extract_direct_target(ops)
                mm = _ABS_MEM_VA_RE.search(ops)
                iat_target = int(mm.group(1), 16) if mm else insn.comment_va
                is_chkstk_call = (
                    (target is not None and target in chkstk_thunks)
                    or (iat_target is not None and iat_target in chkstk_iat_vas)
                )
                if is_chkstk_call:
                    if last_eax_imm is not None and last_eax_imm >= 0:
                        cur_local_alloc += last_eax_imm
                        peak_local_alloc = max(peak_local_alloc, cur_local_alloc)
                    else:
                        reason = f'dynamic _chkstk/_alloca_probe call at 0x{insn.va:x} without constant eax'
                        fn.dynamic_stack = True
                        fn.dynamic_reasons.append(reason)
                        warnings.append(f'dynamic_stack_allocation: {fn.name}: {reason}')
                    last_eax_imm = None
                    continue

                seen_call = True
                peak_arg_bytes = max(peak_arg_bytes, pending_arg_bytes)
                pending_arg_bytes = 0
                last_eax_imm = None
                if target is not None:
                    if target in funcs and target not in chkstk_thunks:
                        fn.direct_callees.add(target)
                else:
                    if iat_target is None or iat_target not in iat_va_to_symbol:
                        fn.indirect_calls += 1
                continue

            if mnem in X86_BRANCH_MNEMONICS or mnem in X86_TERMINATOR_MNEMONICS:
                seen_branch = True
                pending_arg_bytes = 0
                last_eax_imm = None
                continue

            imm_val = _extract_mov_eax_imm(insn)
            if imm_val is not None:
                last_eax_imm = imm_val
            elif _modifies_eax(insn):
                last_eax_imm = None

        fn.alloc_bytes = peak_local_alloc
        fn.saved_regs_bytes = saved_bytes
        fn.align_slack_bytes = align_slack
        fn.outgoing_args_bytes = peak_arg_bytes

    return warnings


def find_call_cycles(funcs: dict[int, FunctionStackInfo]) -> list[list[int]]:
    """Find all self-recursion and multi-node SCC cycles using iterative Tarjan SCC."""
    index_counter = 0
    indices: dict[int, int] = {}
    lowlink: dict[int, int] = {}
    on_stack: set[int] = set()
    tarjan_stack: list[int] = []
    cycles: list[list[int]] = []

    for start in sorted(funcs.keys()):
        if start in indices:
            continue
        call_stack: list[tuple[int, list[int], int]] = [
            (start, sorted(w for w in funcs[start].direct_callees if w in funcs), 0)
        ]
        indices[start] = lowlink[start] = index_counter
        index_counter += 1
        tarjan_stack.append(start)
        on_stack.add(start)

        while call_stack:
            v, neighbors, n_idx = call_stack[-1]
            if n_idx < len(neighbors):
                call_stack[-1] = (v, neighbors, n_idx + 1)
                w = neighbors[n_idx]
                if w not in indices:
                    indices[w] = lowlink[w] = index_counter
                    index_counter += 1
                    tarjan_stack.append(w)
                    on_stack.add(w)
                    call_stack.append((w, sorted(x for x in funcs[w].direct_callees if x in funcs), 0))
                elif w in on_stack:
                    lowlink[v] = min(lowlink[v], indices[w])
            else:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    lowlink[parent] = min(lowlink[parent], lowlink[v])
                if lowlink[v] == indices[v]:
                    scc: list[int] = []
                    while True:
                        w = tarjan_stack.pop()
                        on_stack.remove(w)
                        scc.append(w)
                        if w == v:
                            break
                    scc.sort()
                    if len(scc) > 1 or (len(scc) == 1 and v in funcs[v].direct_callees):
                        cycles.append(scc)

    return cycles


def load_cycle_allowlist(path: Path) -> list[CycleAllowlistEntry]:
    """Load and validate a JSON cycle allowlist requiring bounded max_depth and non-empty proof."""
    try:
        raw = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, json.JSONDecodeError) as exc:
        raise KernelStackAuditError(f'Failed to load cycle allowlist {path}: {exc}') from exc

    entries_raw = raw.get('allowed_cycles', raw) if isinstance(raw, dict) else raw
    if not isinstance(entries_raw, list):
        raise KernelStackAuditError('Cycle allowlist must be a JSON list or {"allowed_cycles": [...]}')

    entries: list[CycleAllowlistEntry] = []
    for idx, item in enumerate(entries_raw):
        if not isinstance(item, dict):
            raise KernelStackAuditError(f'Allowlist entry #{idx} must be a JSON object')
        nodes = item.get('nodes')
        max_depth = item.get('max_depth')
        proof = item.get('proof')
        if not isinstance(nodes, list) or not nodes or not all(isinstance(n, str) and n.strip() for n in nodes):
            raise KernelStackAuditError(f'Allowlist entry #{idx} must provide non-empty string list "nodes"')
        if not isinstance(max_depth, int) or isinstance(max_depth, bool) or max_depth < 1:
            raise KernelStackAuditError(f'Allowlist entry #{idx} must provide integer "max_depth" >= 1')
        if not isinstance(proof, str) or not proof.strip():
            raise KernelStackAuditError(f'Allowlist entry #{idx} must provide non-empty "proof"')
        normalized = frozenset(n.strip().lower() for n in nodes)
        entries.append(CycleAllowlistEntry(nodes=normalized, max_depth=max_depth, proof=proof.strip()))
    return entries


def _match_cycle_allowlist(
    cycle: list[int],
    funcs: dict[int, FunctionStackInfo],
    allowlist: list[CycleAllowlistEntry],
) -> CycleAllowlistEntry | None:
    for entry in allowlist:
        all_matched = True
        for va in cycle:
            fn = funcs[va]
            keys = {f'0x{va:x}', fn.name.lower()}
            if not (keys & entry.nodes):
                all_matched = False
                break
        if all_matched:
            return entry
    return None


def compute_call_chains(
    funcs: dict[int, FunctionStackInfo],
    allowlist: list[CycleAllowlistEntry] | None = None,
) -> tuple[list[tuple[int, list[int]]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Compute worst-case direct call chains with memoized DFS and SCC cycle rejection."""
    allowlist = allowlist or []
    cycles = find_call_cycles(funcs)
    cycle_violations: list[dict[str, Any]] = []
    allowlisted_cycles: list[dict[str, Any]] = []
    scc_depth_limit: dict[int, int] = {}
    node_to_scc_id: dict[int, int] = {}

    for scc_id, cycle in enumerate(cycles):
        matched = _match_cycle_allowlist(cycle, funcs, allowlist)
        cycle_record = {
            'nodes': [{'va': f'0x{va:x}', 'name': funcs[va].name, 'frame_bytes': funcs[va].frame_bytes} for va in cycle],
        }
        for va in cycle:
            node_to_scc_id[va] = scc_id
        if matched is not None:
            scc_depth_limit[scc_id] = matched.max_depth
            allowlisted_cycles.append({
                **cycle_record,
                'max_depth': matched.max_depth,
                'proof': matched.proof,
            })
        else:
            scc_depth_limit[scc_id] = 1
            cycle_violations.append({
                **cycle_record,
                'reason': 'Unallowlisted recursion / call-graph cycle detected',
            })

    memo_dag: dict[int, tuple[int, list[int]]] = {}

    def dfs(va: int, scc_visits: dict[int, int]) -> tuple[int, list[int]]:
        scc_id = node_to_scc_id.get(va)
        if scc_id is None and va in memo_dag:
            return memo_dag[va]

        fn = funcs[va]
        if scc_id is not None:
            used = scc_visits.get(scc_id, 0)
            limit = scc_depth_limit[scc_id]
            if used >= limit:
                return 0, []
            next_visits = dict(scc_visits)
            next_visits[scc_id] = used + 1
        else:
            next_visits = scc_visits

        best_sub = 0
        best_path: list[int] = []
        for callee in sorted(fn.direct_callees):
            if callee not in funcs:
                continue
            callee_scc = node_to_scc_id.get(callee)
            if callee_scc is not None and next_visits.get(callee_scc, 0) >= scc_depth_limit[callee_scc]:
                continue
            sub_cost, sub_path = dfs(callee, next_visits)
            if sub_cost > best_sub or (sub_cost == best_sub and len(sub_path) > len(best_path)):
                best_sub = sub_cost
                best_path = sub_path

        res = (fn.frame_bytes + best_sub, [va] + best_path)
        if scc_id is None:
            memo_dag[va] = res
        return res

    chains: list[tuple[int, list[int]]] = []
    for va in sorted(funcs.keys()):
        chains.append(dfs(va, {}))
    chains.sort(key=lambda item: (item[0], len(item[1])), reverse=True)
    return chains, cycle_violations, allowlisted_cycles


def audit_pe_stack_from_inputs(
    *,
    arch: str,
    funcs: dict[int, FunctionStackInfo],
    warnings: list[str],
    max_frame: int | None = None,
    max_chain: int | None = None,
    allowlist: list[CycleAllowlistEntry] | None = None,
    boundaries_source: str = 'pdata',
    unresolvable_boundaries: bool = False,
    strict_warnings: bool = False,
    binary_label: str = '<synthetic>',
    top_n: int = 10,
    notes: list[str] | None = None,
) -> dict[str, Any]:
    """Evaluate stack thresholds, cycles, and warnings against parsed function stack info."""
    if arch not in DEFAULT_THRESHOLDS:
        raise KernelStackAuditError(f'Unsupported architecture: {arch}')

    frame_limit = max_frame if max_frame is not None else DEFAULT_THRESHOLDS[arch]['max_frame']
    chain_limit = max_chain if max_chain is not None else DEFAULT_THRESHOLDS[arch]['max_chain']

    chains, cycle_violations, allowlisted_cycles = compute_call_chains(funcs, allowlist=allowlist)

    sorted_funcs = sorted(funcs.values(), key=lambda f: (f.frame_bytes, f.start_va), reverse=True)
    frame_violations: list[dict[str, Any]] = []
    for fn in sorted_funcs:
        if fn.frame_bytes > frame_limit:
            frame_violations.append({
                'va': f'0x{fn.start_va:x}',
                'name': fn.name,
                'frame_bytes': fn.frame_bytes,
                'prologue_bytes': fn.prologue_bytes,
                'limit_bytes': frame_limit,
            })

    chain_violations: list[dict[str, Any]] = []
    for total_bytes, path in chains:
        if total_bytes > chain_limit:
            chain_violations.append({
                'total_bytes': total_bytes,
                'limit_bytes': chain_limit,
                'chain': [
                    {'va': f'0x{va:x}', 'name': funcs[va].name, 'frame_bytes': funcs[va].frame_bytes}
                    for va in path
                ],
            })

    dynamic_funcs = [
        {'va': f'0x{fn.start_va:x}', 'name': fn.name, 'reasons': list(fn.dynamic_reasons)}
        for fn in sorted_funcs
        if fn.dynamic_stack
    ]
    has_dynamic_stack = bool(dynamic_funcs)

    if not funcs:
        unresolvable_boundaries = True
        if not any('zero functions discovered' in w for w in warnings):
            warnings = list(warnings) + [
                'unresolvable_function_boundaries: zero functions discovered; refusing to silently pass or report 0 bytes'
            ]

    passed = (
        len(funcs) > 0
        and len(frame_violations) == 0
        and len(chain_violations) == 0
        and len(cycle_violations) == 0
        and (not strict_warnings or (not warnings and not has_dynamic_stack and not unresolvable_boundaries))
    )

    top_functions = [
        {
            'va': f'0x{fn.start_va:x}',
            'end_va': f'0x{fn.end_va:x}',
            'name': fn.name,
            'frame_bytes': fn.frame_bytes,
            'prologue_bytes': fn.prologue_bytes,
            'alloc_bytes': fn.alloc_bytes,
            'saved_regs_bytes': fn.saved_regs_bytes,
            'machframe_bytes': fn.machframe_bytes,
            'align_slack_bytes': fn.align_slack_bytes,
            'outgoing_args_bytes': fn.outgoing_args_bytes,
            'ret_addr_bytes': fn.ret_addr_bytes,
            'dynamic_stack': fn.dynamic_stack,
        }
        for fn in sorted_funcs[:top_n]
    ]

    top_chains = [
        {
            'total_bytes': total_bytes,
            'depth': len(path),
            'chain': [
                {'va': f'0x{va:x}', 'name': funcs[va].name, 'frame_bytes': funcs[va].frame_bytes}
                for va in path
            ],
        }
        for total_bytes, path in chains[:top_n]
    ]

    return {
        'binary': binary_label,
        'arch': arch,
        'boundaries_source': boundaries_source,
        'function_count': len(funcs),
        'direct_edge_count': sum(len(fn.direct_callees) for fn in funcs.values()),
        'indirect_call_sites': sum(fn.indirect_calls for fn in funcs.values()),
        'thresholds': {'max_frame_bytes': frame_limit, 'max_chain_bytes': chain_limit},
        'max_function_frame_bytes': sorted_funcs[0].frame_bytes if sorted_funcs else None,
        'max_call_chain_bytes': chains[0][0] if chains else None,
        'flags': {
            'unresolvable_boundaries': unresolvable_boundaries,
            'dynamic_stack_allocation': has_dynamic_stack,
        },
        'warnings': list(warnings),
        'notes': list(notes or ()),
        'dynamic_stack_functions': dynamic_funcs,
        'frame_violations': frame_violations,
        'chain_violations': chain_violations,
        'cycle_violations': cycle_violations,
        'allowlisted_cycles': allowlisted_cycles,
        'top_functions': top_functions,
        'top_chains': top_chains,
        'passed': passed,
    }


def audit_sys_binary(
    binary_path: Path,
    *,
    arch: str = 'auto',
    map_path: Path | None = None,
    max_frame: int | None = None,
    max_chain: int | None = None,
    allow_cycle_path: Path | None = None,
    strict_warnings: bool = False,
    top_n: int = 10,
    llvm_readobj: str | None = None,
    llvm_objdump: str | None = None,
) -> dict[str, Any]:
    """Audit a linked Windows x64 or x86 `.sys` PE image."""
    if not binary_path.is_file():
        raise KernelStackAuditError(f'Binary not found: {binary_path}')

    raw_pe = binary_path.read_bytes()
    pe = inspect_pe_bytes(raw_pe)
    if arch != 'auto' and arch != pe.arch:
        raise KernelStackAuditError(f'Architecture mismatch for {binary_path}: binary is {pe.arch}, requested {arch}')

    allowlist = load_cycle_allowlist(allow_cycle_path) if allow_cycle_path else []
    map_info: MSVCMapInfo | None = None
    if map_path is not None:
        if not map_path.is_file():
            raise KernelStackAuditError(f'Map file not found: {map_path}')
        map_info = parse_msvc_map(map_path.read_text(encoding='utf-8', errors='replace'), image_base=pe.image_base)

    objdump_bin = find_llvm_tool('llvm-objdump', override=llvm_objdump)
    if objdump_bin is None:
        raise KernelStackAuditError('Could not locate llvm-objdump (or Xcode objdump); specify --llvm-objdump')

    dis_proc = subprocess.run(
        [objdump_bin, '-d', '--x86-asm-syntax=intel', str(binary_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if dis_proc.returncode != 0:
        raise KernelStackAuditError(
            f'{objdump_bin} failed on {binary_path} (rc={dis_proc.returncode}): {dis_proc.stderr.strip()}'
        )
    insns = parse_objdump_disassembly(dis_proc.stdout)

    warnings: list[str] = []
    notes: list[str] = []
    unresolvable_boundaries = False

    if pe.arch == 'x64':
        readobj_bin = find_llvm_tool('llvm-readobj', override=llvm_readobj)
        if readobj_bin is not None:
            uw_proc = subprocess.run(
                [readobj_bin, '--unwind', str(binary_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if uw_proc.returncode == 0:
                funcs = parse_x64_unwind_text(uw_proc.stdout)
                boundaries_source = 'llvm-readobj-pdata'
            elif llvm_readobj is not None:
                raise KernelStackAuditError(
                    f'{readobj_bin} --unwind failed on {binary_path} (rc={uw_proc.returncode}): {uw_proc.stderr.strip()}'
                )
            else:
                notes.append(
                    f'llvm_readobj_fallback: {readobj_bin} --unwind failed (rc={uw_proc.returncode}); '
                    'fell back to pure-Python PE32+ .pdata/UNWIND_INFO parser'
                )
                funcs = parse_pe_x64_unwind_fallback(raw_pe, pe)
                boundaries_source = 'pe-pdata-fallback'
        else:
            funcs = parse_pe_x64_unwind_fallback(raw_pe, pe)
            boundaries_source = 'pe-pdata-fallback'

        named_vas: dict[int, str] = dict(pe.exports_va_to_symbol)
        if pe.entry_point_va:
            named_vas.setdefault(pe.entry_point_va, 'EntryPoint')
        if map_info is not None:
            for sym in map_info.symbols:
                if sym.is_function:
                    named_vas[sym.va] = sym.name
        for va, fn in funcs.items():
            if va in named_vas:
                fn.name = named_vas[va]

        if not funcs:
            unresolvable_boundaries = True
            warnings.append('unresolvable_function_boundaries: x64 PE contains no .pdata RUNTIME_FUNCTION entries')
        else:
            warnings.extend(
                analyze_x64_callgraph_and_dynamic(funcs, insns, pe.iat_va_to_symbol, extra_named_vas=named_vas)
            )
    else:
        named_vas = dict(pe.exports_va_to_symbol)
        if map_info is not None:
            for sym in map_info.symbols:
                named_vas[sym.va] = sym.name
        chkstk_thunks = _detect_chkstk_thunks(insns, pe.iat_va_to_symbol, extra_named_vas=named_vas)
        iat_thunks = _detect_all_iat_thunks(insns, pe.iat_va_to_symbol)

        if map_info is not None:
            funcs = _build_x86_functions_from_map(pe, map_info)
            boundaries_source = 'map'
            if not funcs:
                unresolvable_boundaries = True
                warnings.append(
                    'unresolvable_function_boundaries: supplied --map file yielded zero executable functions; '
                    'falling back to heuristic x86 boundary recovery'
                )
                funcs = _discover_x86_functions_heuristic(pe, insns, iat_thunks, chkstk_thunks)
                boundaries_source = 'heuristic-fallback'
        else:
            unresolvable_boundaries = True
            warnings.append(
                'unresolvable_function_boundaries: x86 PE has no .pdata table and no --map file was provided; '
                'function boundaries were heuristically inferred and may miss FPO or indirect-only functions'
            )
            funcs = _discover_x86_functions_heuristic(pe, insns, iat_thunks, chkstk_thunks)
            boundaries_source = 'heuristic-no-map'

        warnings.extend(
            analyze_x86_frames_and_callgraph(
                funcs,
                insns,
                pe.iat_va_to_symbol,
                chkstk_thunks,
                heuristic_boundaries=unresolvable_boundaries,
            )
        )

    return audit_pe_stack_from_inputs(
        arch=pe.arch,
        funcs=funcs,
        warnings=warnings,
        max_frame=max_frame,
        max_chain=max_chain,
        allowlist=allowlist,
        boundaries_source=boundaries_source,
        unresolvable_boundaries=unresolvable_boundaries,
        strict_warnings=strict_warnings,
        binary_label=str(binary_path),
        top_n=top_n,
        notes=notes,
    )


def format_report_text(report: dict[str, Any]) -> str:
    lines: list[str] = []
    status = 'PASS' if report['passed'] else 'FAIL'
    th = report['thresholds']
    lines.append(
        f"[{status}] {report['binary']} (arch={report['arch']}, boundaries={report['boundaries_source']}, "
        f"funcs={report['function_count']}, direct_edges={report['direct_edge_count']}, "
        f"indirect_calls={report['indirect_call_sites']})"
    )
    lines.append(
        f"  Max single frame: {report['max_function_frame_bytes']} B (limit <= {th['max_frame_bytes']} B) | "
        f"Max direct call chain: {report['max_call_chain_bytes']} B (limit <= {th['max_chain_bytes']} B)"
    )

    for note in report.get('notes', ()):
        lines.append(f"  NOTE: {note}")

    for w in report['warnings']:
        lines.append(f"  WARNING: {w}")

    if report['cycle_violations']:
        lines.append(f"  CYCLE VIOLATIONS ({len(report['cycle_violations'])}):")
        for cv in report['cycle_violations']:
            nodes = ', '.join(f"{n['name']}({n['va']})" for n in cv['nodes'])
            lines.append(f"    - {nodes}: {cv['reason']}")

    if report['frame_violations']:
        lines.append(f"  SINGLE-FUNCTION FRAME VIOLATIONS ({len(report['frame_violations'])}):")
        for fv in report['frame_violations']:
            lines.append(
                f"    - {fv['name']} ({fv['va']}): {fv['frame_bytes']} B > {fv['limit_bytes']} B "
                f"(prologue={fv['prologue_bytes']} B)"
            )

    if report['chain_violations']:
        lines.append(f"  CALL-CHAIN VIOLATIONS ({len(report['chain_violations'])}):")
        for cv in report['chain_violations'][:5]:
            chain_str = ' -> '.join(f"{n['name']}({n['frame_bytes']}B)" for n in cv['chain'])
            lines.append(f"    - {cv['total_bytes']} B > {cv['limit_bytes']} B: {chain_str}")

    if report['top_functions']:
        lines.append('  Top functions by stack frame:')
        for fn in report['top_functions'][:5]:
            dyn = ' [DYNAMIC]' if fn['dynamic_stack'] else ''
            lines.append(
                f"    - {fn['name']} ({fn['va']}): {fn['frame_bytes']} B "
                f"(alloc={fn['alloc_bytes']}, saved={fn['saved_regs_bytes']}, ret={fn['ret_addr_bytes']}){dyn}"
            )

    if report['top_chains']:
        lines.append('  Top direct call chains:')
        for ch in report['top_chains'][:3]:
            chain_str = ' -> '.join(f"{n['name']}({n['frame_bytes']}B)" for n in ch['chain'])
            lines.append(f"    - {ch['total_bytes']} B (depth={ch['depth']}): {chain_str}")

    return '\n'.join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='Static kernel stack depth auditor for linked Windows x64/x86 .sys drivers.'
    )
    parser.add_argument('binary', type=Path, help='Path to linked Windows kernel .sys PE binary')
    parser.add_argument('--arch', choices=('auto', 'x64', 'x86'), default='auto', help='Expected PE architecture')
    parser.add_argument('--map', dest='map_path', type=Path, default=None, help='Optional MSVC linker .map file')
    parser.add_argument('--max-frame', type=int, default=None, help='Override max single-function frame size in bytes')
    parser.add_argument('--max-chain', type=int, default=None, help='Override max direct call-chain depth in bytes')
    parser.add_argument(
        '--allow-cycle',
        dest='allow_cycle_path',
        type=Path,
        default=None,
        help='Optional JSON file allowlisting bounded cycles with proof',
    )
    parser.add_argument('--top', type=int, default=10, help='Number of top functions/chains to include (default: 10)')
    parser.add_argument(
        '--strict-warnings',
        action='store_true',
        help='Fail audit if dynamic stack allocation or unresolvable boundary warnings occur',
    )
    parser.add_argument('--llvm-readobj', default=None, help='Explicit path to llvm-readobj binary')
    parser.add_argument('--llvm-objdump', default=None, help='Explicit path to llvm-objdump binary')
    parser.add_argument('--json', action='store_true', help='Emit JSON report to stdout')
    args = parser.parse_args(argv)

    try:
        report = audit_sys_binary(
            args.binary,
            arch=args.arch,
            map_path=args.map_path,
            max_frame=args.max_frame,
            max_chain=args.max_chain,
            allow_cycle_path=args.allow_cycle_path,
            strict_warnings=args.strict_warnings,
            top_n=max(1, args.top),
            llvm_readobj=args.llvm_readobj,
            llvm_objdump=args.llvm_objdump,
        )
    except KernelStackAuditError as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_report_text(report))

    return 0 if report['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())
