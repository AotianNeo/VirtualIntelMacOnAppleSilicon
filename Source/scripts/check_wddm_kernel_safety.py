#!/usr/bin/env python3
"""Static HVCI and multi-OS NX-pool safety checker for WDDM kernel driver sources.

Scans `viogpu3d/` and `common/` C/C++ sources (either a checked-out source tree
via `--root` or a unified diff patch via `--patch` for clean CI checkouts) after
stripping C/C++ line comments, block comments, and string/character literals so
explanatory comments never produce false positives.

Enforced rules:
  1. MMIO_EXECUTABLE_FLAG / MMIO_UNRECOGNIZED_PROTECT_FLAG:
     Forbid any `PAGE_EXECUTE*` protection flag in `MmMapIoSpaceEx` calls and
     require explicit non-executable protection (`PAGE_READONLY`,
     `PAGE_READWRITE`, optionally combined with `PAGE_NOCACHE` or
     `PAGE_WRITECOMBINE`).
  2. UNGUARDED_MM_MAP_IO_SPACE:
     Flag bare `MmMapIoSpace(...)` calls that are not guarded to pre-Windows 10
     builds (`VIOGPU_WDDM1`, `VIOGPU_WIN7`, `VIOGPU_VISTA`, `VIOGPU_WIN8`,
     `NTDDI_VERSION < NTDDI_WIN10`, or `_WIN32_WINNT < 0x0A00`).
  3. UNCONDITIONAL_EX_INITIALIZE_DRIVER_RUNTIME:
     Forbid unconditional static calls to `ExInitializeDriverRuntime(...)`
     outside Windows 8+ / modern compile guards (Windows Vista and Windows 7
     `ntoskrnl.exe` do not export `ExInitializeDriverRuntime`).
  4. MISSING_MODERN_POOL_NX_OPTIN:
     Verify that `DriverEntry` opts modern builds into `DrvRtPoolNxOptIn`.
  5. BARE_NONPAGED_POOL / EXECUTABLE_NONPAGED_POOL / NONPAGED_POOL_NX_CASING:
     Flag bare `NonPagedPool` (exempting only `#define NonPagedPoolNx NonPagedPool`
     or `#define VIOGPU_NONPAGED_POOL NonPagedPool` strictly inside a Vista/Win7
     compatibility guard), unconditionally forbid `NonPagedPoolExecute`, and
     flag mismatched `NonPagedPoolNX` casing that bypasses the Win7 shim.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import sys
from typing import Any

SOURCE_SUFFIXES: frozenset[str] = frozenset(('.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx'))
TARGET_SUBDIRS: tuple[str, ...] = ('viogpu3d', 'common')

ALLOWED_MMIO_BASE_FLAGS: frozenset[str] = frozenset(('PAGE_READONLY', 'PAGE_READWRITE'))
ALLOWED_MMIO_CACHE_FLAGS: frozenset[str] = frozenset(('PAGE_NOCACHE', 'PAGE_WRITECOMBINE'))
ALLOWED_MMIO_FLAGS: frozenset[str] = ALLOWED_MMIO_BASE_FLAGS | ALLOWED_MMIO_CACHE_FLAGS

_IDENT_RE = re.compile(r'\b[A-Za-z_][A-Za-z0-9_]*\b')
_MM_MAP_IO_EX_RE = re.compile(r'\bMmMapIoSpaceEx\s*\(')
_MM_MAP_IO_BARE_RE = re.compile(r'\bMmMapIoSpace\s*\(')
_EX_INIT_RUNTIME_RE = re.compile(r'\bExInitializeDriverRuntime\s*\(')
_DRIVER_ENTRY_DEF_RE = re.compile(r'\bDriverEntry\s*\([^;{}]*\)\s*\{', re.DOTALL)
_BARE_NONPAGED_POOL_RE = re.compile(r'\bNonPagedPool\b')
_EXEC_NONPAGED_POOL_RE = re.compile(r'\bNonPagedPoolExecute\b')
_WRONG_CASE_NX_RE = re.compile(r'\bNonPagedPoolNX\b')
_WIN7_COMPAT_MACRO_DEF_RE = re.compile(
    r'^\s*#\s*define\s+(?:NonPagedPoolNx|VIOGPU_NONPAGED_POOL)\s+NonPagedPool\s*$'
)
_DECL_PREFIX_RE = re.compile(
    r'(?:typedef|NTSTATUS|VOID|ULONG|BOOLEAN|WINAPI|NTAPI|EXTERN_C|\*)\s*$'
)


class KernelSafetyCheckError(RuntimeError):
    """Raised on invalid CLI inputs or unreadable source/patch/baseline paths."""


@dataclass(frozen=True)
class SafetyViolation:
    rule: str
    path: str
    line: int
    message: str
    snippet: str = ''

    def baseline_key(self) -> tuple[str, str, int]:
        return (self.rule, self.path, self.line)


def strip_c_comments_and_literals(source: str) -> str:
    """Remove C/C++ `//` comments, `/* ... */` comments, and string/char literal bodies.

    Preserves exact line numbers (all newlines are retained) and keeps outer
    quote delimiters (`""`, `''`) with interior characters replaced by spaces so
    balanced parentheses and token boundaries remain intact.
    """
    out: list[str] = []
    n = len(source)
    i = 0

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ''

        # Line comment // ... (honoring trailing backslash line continuations)
        if ch == '/' and nxt == '/':
            out.append('  ')
            i += 2
            while i < n:
                if source[i] == '\n':
                    # Check for line continuation (`\` or `\` + `\r` before `\n`)
                    prev = i - 1
                    if prev >= 0 and source[prev] == '\r':
                        prev -= 1
                    if prev >= 0 and source[prev] == '\\':
                        out.append('\n')
                        i += 1
                        continue
                    out.append('\n')
                    i += 1
                    break
                out.append('\r' if source[i] == '\r' else ' ')
                i += 1
            continue

        # Block comment /* ... */
        if ch == '/' and nxt == '*':
            out.append('  ')
            i += 2
            while i < n:
                if source[i] == '*' and i + 1 < n and source[i + 1] == '/':
                    out.append('  ')
                    i += 2
                    break
                out.append('\n' if source[i] == '\n' else ('\r' if source[i] == '\r' else ' '))
                i += 1
            continue

        # C++11 raw string literal: R"delim(...)delim", LR"...", u8R"...", uR"...", UR"..."
        if ch in ('R', 'L', 'u', 'U'):
            raw_m = re.match(r'(?:u8|u|U|L)?R"([^\s()\\]{0,16})\(', source[i:])
            if raw_m and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == '_')):
                delim = raw_m.group(1)
                prefix_end = i + raw_m.end()
                close_seq = f'){delim}"'
                close_idx = source.find(close_seq, prefix_end)
                if close_idx != -1:
                    end_idx = close_idx + len(close_seq)
                else:
                    end_idx = n
                out.append('"')
                for k in range(i + 1, end_idx - 1):
                    out.append('\n' if source[k] == '\n' else ('\r' if source[k] == '\r' else ' '))
                if end_idx > i + 1:
                    out.append('"')
                i = end_idx
                continue

        # Standard string literal "..." (with optional L / u / U / u8 prefix)
        if ch == '"':
            out.append('"')
            i += 1
            while i < n:
                c = source[i]
                if c == '\\' and i + 1 < n:
                    nxt_c = source[i + 1]
                    out.append(' ')
                    out.append('\n' if nxt_c == '\n' else ('\r' if nxt_c == '\r' else ' '))
                    i += 2
                    continue
                if c == '"':
                    out.append('"')
                    i += 1
                    break
                out.append('\n' if c == '\n' else ('\r' if c == '\r' else ' '))
                i += 1
            continue

        # Character / multi-character literal '...' (e.g. 'a', '\'', 'OIVg')
        if ch == "'":
            out.append("'")
            i += 1
            while i < n:
                c = source[i]
                if c == '\\' and i + 1 < n:
                    nxt_c = source[i + 1]
                    out.append(' ')
                    out.append('\n' if nxt_c == '\n' else ('\r' if nxt_c == '\r' else ' '))
                    i += 2
                    continue
                if c == "'":
                    out.append("'")
                    i += 1
                    break
                if c == '\n':
                    out.append('\n')
                    i += 1
                    break
                out.append('\r' if c == '\r' else ' ')
                i += 1
            continue

        out.append(ch)
        i += 1

    return ''.join(out)


ALL_OS_TARGETS: frozenset[str] = frozenset(('vista', 'win7', 'win8', 'modern'))

_TARGET_NTDDI: dict[str, int] = {
    'vista': 0x06000000,
    'win7': 0x06010000,
    'win8': 0x06020000,
    'modern': 0x0A000000,
}

_TARGET_WINNT: dict[str, int] = {
    'vista': 0x0600,
    'win7': 0x0601,
    'win8': 0x0602,
    'modern': 0x0A00,
}

_KNOWN_PREPROC_CONSTS: dict[str, int] = {
    'NTDDI_VISTA': 0x06000000,
    'NTDDI_VISTASP1': 0x06000100,
    'NTDDI_VISTASP2': 0x06000200,
    'NTDDI_WIN7': 0x06010000,
    'NTDDI_WIN8': 0x06020000,
    'NTDDI_WINBLUE': 0x06030000,
    'NTDDI_WINTHRESHOLD': 0x0A000000,
    'NTDDI_WIN10': 0x0A000000,
    '_WIN32_WINNT_VISTA': 0x0600,
    '_WIN32_WINNT_WIN7': 0x0601,
    '_WIN32_WINNT_WIN8': 0x0602,
    '_WIN32_WINNT_WINBLUE': 0x0603,
    '_WIN32_WINNT_WIN10': 0x0A00,
}

_PP_TOKEN_RE = re.compile(
    r'\s*(?:(\|\||&&|>=|<=|==|!=|[!()<>])|(0x[0-9a-fA-F]+[uUlL]*|\d+[uUlL]*)|([A-Za-z_][A-Za-z0-9_]*)|(\S))'
)


@dataclass(frozen=True)
class GuardContext:
    reachable_targets: frozenset[str] = ALL_OS_TARGETS

    @property
    def legacy_win7_or_vista_only(self) -> bool:
        return bool(self.reachable_targets) and self.reachable_targets <= frozenset(('vista', 'win7'))

    @property
    def legacy_pre_win10(self) -> bool:
        return 'modern' not in self.reachable_targets

    @property
    def safe_for_ex_init_driver_runtime(self) -> bool:
        return 'vista' not in self.reachable_targets and 'win7' not in self.reachable_targets


@dataclass
class _PreprocFrame:
    prior_conditions: list[str]
    current_condition: str
    is_else: bool = False


def _to_tribool(val: Any) -> bool | None:
    if val is None:
        return None
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val != 0
    return None


def _tri_not(val: bool | None) -> bool | None:
    return None if val is None else (not val)


def _tri_and(a: bool | None, b: bool | None) -> bool | None:
    if a is False or b is False:
        return False
    if a is True and b is True:
        return True
    return None


def _tri_or(a: bool | None, b: bool | None) -> bool | None:
    if a is True or b is True:
        return True
    if a is False and b is False:
        return False
    return None


def _eval_defined_for_target(macro: str, target: str) -> bool | None:
    if macro == 'VIOGPU_VISTA':
        return target == 'vista'
    if macro == 'VIOGPU_WIN7':
        return target == 'win7'
    if macro == 'VIOGPU_WIN8':
        return target == 'win8'
    if macro == 'VIOGPU_WDDM1':
        return target in ('vista', 'win7', 'win8')
    if macro in ('NTDDI_VERSION', '_WIN32_WINNT'):
        return True
    return None


def _eval_ident_for_target(ident: str, target: str) -> int | None:
    if ident == 'NTDDI_VERSION':
        return _TARGET_NTDDI[target]
    if ident == '_WIN32_WINNT':
        return _TARGET_WINNT[target]
    if ident in _KNOWN_PREPROC_CONSTS:
        return _KNOWN_PREPROC_CONSTS[ident]
    if ident.startswith('NTDDI_WIN10_'):
        return 0x0A000000
    if ident.startswith('NTDDI_WIN7'):
        return 0x06010000
    if ident.startswith('NTDDI_VISTA'):
        return 0x06000000
    if ident == 'VIOGPU_VISTA':
        return 1 if target == 'vista' else 0
    if ident == 'VIOGPU_WIN7':
        return 1 if target == 'win7' else 0
    if ident == 'VIOGPU_WIN8':
        return 1 if target == 'win8' else 0
    if ident == 'VIOGPU_WDDM1':
        return 1 if target in ('vista', 'win7', 'win8') else 0
    return None


def _eval_preproc_condition_for_target(cond: str, target: str) -> bool | None:
    """Evaluate a C preprocessor `#if` expression on one OS target in 3-valued logic."""
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(cond):
        m = _PP_TOKEN_RE.match(cond, pos)
        if not m:
            break
        pos = m.end()
        if m.group(1):
            tokens.append(('OP', m.group(1)))
        elif m.group(2):
            tokens.append(('NUM', m.group(2)))
        elif m.group(3):
            tokens.append(('IDENT', m.group(3)))
        elif m.group(4):
            tokens.append(('OTHER', m.group(4)))

    if not tokens:
        return None

    idx = 0

    def peek() -> tuple[str, str] | None:
        return tokens[idx] if idx < len(tokens) else None

    def consume() -> tuple[str, str]:
        nonlocal idx
        tok = tokens[idx]
        idx += 1
        return tok

    def parse_or() -> Any:
        left = parse_and()
        while (tok := peek()) is not None and tok == ('OP', '||'):
            consume()
            right = parse_and()
            left = _tri_or(_to_tribool(left), _to_tribool(right))
        return left

    def parse_and() -> Any:
        left = parse_cmp()
        while (tok := peek()) is not None and tok == ('OP', '&&'):
            consume()
            right = parse_cmp()
            left = _tri_and(_to_tribool(left), _to_tribool(right))
        return left

    def parse_cmp() -> Any:
        left = parse_unary()
        tok = peek()
        if tok is not None and tok[0] == 'OP' and tok[1] in ('>=', '<=', '>', '<', '==', '!='):
            op = consume()[1]
            right = parse_unary()
            if type(left) is int and type(right) is int:
                if op == '>=':
                    return left >= right
                if op == '<=':
                    return left <= right
                if op == '>':
                    return left > right
                if op == '<':
                    return left < right
                if op == '==':
                    return left == right
                if op == '!=':
                    return left != right
            return None
        return left

    def parse_unary() -> Any:
        tok = peek()
        if tok == ('OP', '!'):
            consume()
            return _tri_not(_to_tribool(parse_unary()))
        return parse_primary()

    def parse_primary() -> Any:
        tok = peek()
        if tok is None:
            return None
        kind, val = tok
        if tok == ('OP', '('):
            consume()
            inner = parse_or()
            if peek() == ('OP', ')'):
                consume()
            return inner
        if kind == 'IDENT' and val == 'defined':
            consume()
            if peek() == ('OP', '('):
                consume()
                nt = peek()
                macro = consume()[1] if (nt is not None and nt[0] == 'IDENT') else ''
                if peek() == ('OP', ')'):
                    consume()
                return _eval_defined_for_target(macro, target) if macro else None
            nt = peek()
            if nt is not None and nt[0] == 'IDENT':
                return _eval_defined_for_target(consume()[1], target)
            return None
        if kind == 'NUM':
            consume()
            num_str = val.rstrip('uUlL')
            try:
                return int(num_str, 0)
            except ValueError:
                return None
        if kind == 'IDENT':
            consume()
            return _eval_ident_for_target(val, target)
        consume()
        return None

    res = parse_or()
    if idx != len(tokens):
        return None
    return _to_tribool(res)


def _compute_guard_contexts(stripped_lines: list[str]) -> list[GuardContext]:
    """Compute exact reachable OS target set for every 0-based line in `stripped_lines`."""
    stack: list[_PreprocFrame] = []
    contexts: list[GuardContext] = []

    def current_ctx() -> GuardContext:
        reachable = set(ALL_OS_TARGETS)
        for frame in stack:
            for target in list(reachable):
                # Target cannot reach this branch if any prior branch in the same
                # `#if/#elif` chain was unconditionally True on this target.
                if any(_eval_preproc_condition_for_target(p, target) is True for p in frame.prior_conditions):
                    reachable.discard(target)
                    continue
                if not frame.is_else:
                    if _eval_preproc_condition_for_target(frame.current_condition, target) is False:
                        reachable.discard(target)
        return GuardContext(reachable_targets=frozenset(reachable))

    i = 0
    total = len(stripped_lines)
    while i < total:
        line = stripped_lines[i]
        m = re.match(r'^\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b(.*)$', line)
        if m:
            directive = m.group(1)
            rest = m.group(2).strip()
            # Handle line continuations on preprocessor directives.
            consumed = 1
            while rest.endswith('\\') and i + consumed < total:
                rest = rest[:-1].rstrip() + ' ' + stripped_lines[i + consumed].strip()
                consumed += 1

            if directive == 'ifdef':
                cond = f'defined({rest.split()[0]})' if rest.split() else ''
                stack.append(_PreprocFrame(prior_conditions=[], current_condition=cond, is_else=False))
            elif directive == 'ifndef':
                cond = f'!defined({rest.split()[0]})' if rest.split() else ''
                stack.append(_PreprocFrame(prior_conditions=[], current_condition=cond, is_else=False))
            elif directive == 'if':
                stack.append(_PreprocFrame(prior_conditions=[], current_condition=rest, is_else=False))
            elif directive == 'elif':
                if stack:
                    top = stack[-1]
                    if not top.is_else and top.current_condition:
                        top.prior_conditions.append(top.current_condition)
                    top.current_condition = rest
                    top.is_else = False
            elif directive == 'else':
                if stack:
                    top = stack[-1]
                    if not top.is_else and top.current_condition:
                        top.prior_conditions.append(top.current_condition)
                    top.current_condition = ''
                    top.is_else = True
            elif directive == 'endif':
                if stack:
                    stack.pop()

            ctx = current_ctx()
            for _ in range(consumed):
                contexts.append(ctx)
            i += consumed
            continue

        contexts.append(current_ctx())
        i += 1

    return contexts


def _extract_balanced_call_args(text: str, open_paren_idx: int) -> tuple[str, int] | None:
    """Given index of `(`, return `(inside_args, close_paren_idx)` handling nested parens."""
    depth = 0
    for idx in range(open_paren_idx, len(text)):
        ch = text[idx]
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
            if depth == 0:
                return text[open_paren_idx + 1:idx], idx
    return None


def _split_top_level_args(arg_text: str) -> list[str]:
    args: list[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(arg_text):
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth = max(0, depth - 1)
        elif ch == ',' and depth == 0:
            args.append(arg_text[start:idx].strip())
            start = idx + 1
    args.append(arg_text[start:].strip())
    return args


def _line_number_at(text: str, offset: int) -> int:
    return text.count('\n', 0, offset) + 1


def _extract_balanced_brace_body(text: str, open_brace_idx: int) -> tuple[str, int] | None:
    depth = 0
    for idx in range(open_brace_idx, len(text)):
        ch = text[idx]
        if ch == '{':
            depth += 1
        elif ch == '}':
            depth -= 1
            if depth == 0:
                return text[open_brace_idx + 1:idx], idx
    return None


def _check_mmio_protect_expr(
    protect_expr: str,
    rel_path: str,
    line_no: int,
    snippet: str,
) -> list[SafetyViolation]:
    violations: list[SafetyViolation] = []
    tokens = _IDENT_RE.findall(protect_expr)
    exec_tokens = [t for t in tokens if t.startswith('PAGE_EXECUTE')]
    if exec_tokens:
        violations.append(SafetyViolation(
            rule='MMIO_EXECUTABLE_FLAG',
            path=rel_path,
            line=line_no,
            message=f'Forbidden executable MMIO mapping flag(s) in MmMapIoSpaceEx: {", ".join(exec_tokens)}',
            snippet=snippet,
        ))
        return violations

    # Ensure no raw numeric protection literal sneaks past flag validation and
    # require an explicit non-executable base protection flag.
    stripped_expr = re.sub(r'\b(?:PAGE_READONLY|PAGE_READWRITE|PAGE_NOCACHE|PAGE_WRITECOMBINE)\b', '', protect_expr)
    stripped_expr = re.sub(r'\(\s*ULONG\s*\)', '', stripped_expr)
    has_base = any(t in ALLOWED_MMIO_BASE_FLAGS for t in tokens)
    unknown_tokens = [t for t in tokens if t not in ALLOWED_MMIO_FLAGS and t != 'ULONG']
    has_numeric = bool(re.search(r'\b(?:0x[0-9a-fA-F]+|\d+)\b', stripped_expr))
    if not has_base or unknown_tokens or has_numeric:
        violations.append(SafetyViolation(
            rule='MMIO_UNRECOGNIZED_PROTECT_FLAG',
            path=rel_path,
            line=line_no,
            message=(
                f'MmMapIoSpaceEx Protect argument `{protect_expr.strip()}` must explicitly use '
                'non-executable flags (PAGE_READONLY / PAGE_READWRITE, optionally with '
                'PAGE_NOCACHE / PAGE_WRITECOMBINE)'
            ),
            snippet=snippet,
        ))
    return violations


def scan_source_text(
    source: str,
    rel_path: str,
    *,
    line_numbers: list[int] | None = None,
    check_driver_entry_nx_optin: bool = True,
) -> list[SafetyViolation]:
    """Run all WDDM kernel safety rules against a C/C++ source text."""
    raw_lines = source.splitlines()
    stripped = strip_c_comments_and_literals(source)
    stripped_lines = stripped.splitlines()
    if len(stripped_lines) < len(raw_lines):
        stripped_lines.extend([''] * (len(raw_lines) - len(stripped_lines)))
    contexts = _compute_guard_contexts(stripped_lines)

    def map_line(idx_1based: int) -> int:
        if line_numbers is not None and 1 <= idx_1based <= len(line_numbers):
            return line_numbers[idx_1based - 1]
        return idx_1based

    def raw_snippet(idx_1based: int) -> str:
        if 1 <= idx_1based <= len(raw_lines):
            return raw_lines[idx_1based - 1].strip()
        return ''

    def ctx_at(idx_1based: int) -> GuardContext:
        if 1 <= idx_1based <= len(contexts):
            return contexts[idx_1based - 1]
        return GuardContext()

    violations: list[SafetyViolation] = []

    # 1. MmMapIoSpaceEx protection flag audit
    for m in _MM_MAP_IO_EX_RE.finditer(stripped):
        open_paren = m.end() - 1
        line_idx = _line_number_at(stripped, m.start())
        extracted = _extract_balanced_call_args(stripped, open_paren)
        if extracted is None:
            violations.append(SafetyViolation(
                rule='MMIO_UNRECOGNIZED_PROTECT_FLAG',
                path=rel_path,
                line=map_line(line_idx),
                message='Could not parse MmMapIoSpaceEx argument list',
                snippet=raw_snippet(line_idx),
            ))
            continue
        arg_str, _ = extracted
        args = _split_top_level_args(arg_str)
        if len(args) < 3:
            violations.append(SafetyViolation(
                rule='MMIO_UNRECOGNIZED_PROTECT_FLAG',
                path=rel_path,
                line=map_line(line_idx),
                message=f'MmMapIoSpaceEx expected 3 arguments, found {len(args)}',
                snippet=raw_snippet(line_idx),
            ))
            continue
        violations.extend(_check_mmio_protect_expr(args[2], rel_path, map_line(line_idx), raw_snippet(line_idx)))

    # 2. Unguarded bare MmMapIoSpace calls
    for m in _MM_MAP_IO_BARE_RE.finditer(stripped):
        line_idx = _line_number_at(stripped, m.start())
        prefix = stripped[max(0, m.start() - 40):m.start()]
        if _DECL_PREFIX_RE.search(prefix):
            continue
        ctx = ctx_at(line_idx)
        if not ctx.legacy_pre_win10:
            violations.append(SafetyViolation(
                rule='UNGUARDED_MM_MAP_IO_SPACE',
                path=rel_path,
                line=map_line(line_idx),
                message=(
                    'Bare MmMapIoSpace() call is not guarded for pre-Windows 10 targets; '
                    'use MmMapIoSpaceEx(..., PAGE_READWRITE / PAGE_WRITECOMBINE / PAGE_NOCACHE) on modern builds'
                ),
                snippet=raw_snippet(line_idx),
            ))

    # 3. Unconditional static ExInitializeDriverRuntime calls
    for m in _EX_INIT_RUNTIME_RE.finditer(stripped):
        line_idx = _line_number_at(stripped, m.start())
        prefix = stripped[max(0, m.start() - 40):m.start()]
        if _DECL_PREFIX_RE.search(prefix):
            continue
        ctx = ctx_at(line_idx)
        if not ctx.safe_for_ex_init_driver_runtime:
            leaked = sorted(t for t in ('vista', 'win7') if t in ctx.reachable_targets)
            violations.append(SafetyViolation(
                rule='UNCONDITIONAL_EX_INITIALIZE_DRIVER_RUNTIME',
                path=rel_path,
                line=map_line(line_idx),
                message=(
                    f'Static ExInitializeDriverRuntime() is reachable on {", ".join(leaked)} '
                    '(export absent in Vista/Win7 ntoskrnl.exe); guard with NTDDI_VERSION >= NTDDI_WIN8 '
                    'or !defined(VIOGPU_VISTA) && !defined(VIOGPU_WIN7) / !defined(VIOGPU_WDDM1)'
                ),
                snippet=raw_snippet(line_idx),
            ))

    # 4. Verify modern DriverEntry opts into DrvRtPoolNxOptIn
    if check_driver_entry_nx_optin:
        for dm in _DRIVER_ENTRY_DEF_RE.finditer(stripped):
            brace_idx = dm.end() - 1
            entry_line = _line_number_at(stripped, dm.start())
            extracted = _extract_balanced_brace_body(stripped, brace_idx)
            if extracted is None:
                continue
            body_text, body_end = extracted
            body_start_offset = brace_idx + 1
            has_valid_nx_optin = False

            # Check for properly guarded static ExInitializeDriverRuntime(DrvRtPoolNxOptIn)
            for em in _EX_INIT_RUNTIME_RE.finditer(body_text):
                call_abs = body_start_offset + em.start()
                call_line = _line_number_at(stripped, call_abs)
                ctx = ctx_at(call_line)
                call_args = _extract_balanced_call_args(body_text, em.end() - 1)
                if call_args is not None and re.search(r'\bDrvRtPoolNxOptIn\b', call_args[0]):
                    if 'modern' in ctx.reachable_targets and ctx.safe_for_ex_init_driver_runtime:
                        has_valid_nx_optin = True
                        break

            # Also accept dynamic runtime opt-in via function pointer passing DrvRtPoolNxOptIn
            if not has_valid_nx_optin:
                for opt_m in re.finditer(r'\bDrvRtPoolNxOptIn\b', body_text):
                    opt_abs = body_start_offset + opt_m.start()
                    opt_line = _line_number_at(stripped, opt_abs)
                    ctx = ctx_at(opt_line)
                    if 'modern' not in ctx.reachable_targets:
                        continue
                    before = body_text[max(0, opt_m.start() - 80):opt_m.start()]
                    if '(' in before and not re.search(r'\bExInitializeDriverRuntime\s*\([^()]*$', before):
                        has_valid_nx_optin = True
                        break

            if not has_valid_nx_optin:
                violations.append(SafetyViolation(
                    rule='MISSING_MODERN_POOL_NX_OPTIN',
                    path=rel_path,
                    line=map_line(entry_line),
                    message=(
                        'DriverEntry does not opt modern builds into DrvRtPoolNxOptIn '
                        '(add guarded ExInitializeDriverRuntime(DrvRtPoolNxOptIn) or dynamic '
                        'MmGetSystemRoutineAddress opt-in)'
                    ),
                    snippet=raw_snippet(entry_line),
                ))

    # 5. Bare NonPagedPool, NonPagedPoolExecute, and NonPagedPoolNX casing
    for idx0, s_line in enumerate(stripped_lines):
        line_idx = idx0 + 1
        ctx = ctx_at(line_idx)

        if _EXEC_NONPAGED_POOL_RE.search(s_line):
            violations.append(SafetyViolation(
                rule='EXECUTABLE_NONPAGED_POOL',
                path=rel_path,
                line=map_line(line_idx),
                message='Executable pool type NonPagedPoolExecute is forbidden; use NonPagedPoolNx / VIOGPU_NONPAGED_POOL',
                snippet=raw_snippet(line_idx),
            ))

        if _WRONG_CASE_NX_RE.search(s_line):
            violations.append(SafetyViolation(
                rule='NONPAGED_POOL_NX_CASING',
                path=rel_path,
                line=map_line(line_idx),
                message=(
                    'Uppercase NonPagedPoolNX bypasses the Windows 7/Vista `#define NonPagedPoolNx NonPagedPool` '
                    'compatibility shim; use NonPagedPoolNx or VIOGPU_NONPAGED_POOL'
                ),
                snippet=raw_snippet(line_idx),
            ))

        if _BARE_NONPAGED_POOL_RE.search(s_line):
            if _WIN7_COMPAT_MACRO_DEF_RE.match(s_line) and ctx.legacy_win7_or_vista_only:
                continue
            violations.append(SafetyViolation(
                rule='BARE_NONPAGED_POOL',
                path=rel_path,
                line=map_line(line_idx),
                message='Bare NonPagedPool is forbidden; use NonPagedPoolNx or VIOGPU_NONPAGED_POOL',
                snippet=raw_snippet(line_idx),
            ))

    violations.sort(key=lambda v: (v.path, v.line, v.rule))
    return violations


def _is_target_driver_relpath(rel_posix: str) -> bool:
    norm = rel_posix.lstrip('./')
    parts = norm.split('/')
    if len(parts) < 2 or parts[0] not in TARGET_SUBDIRS:
        return False
    # Ignore build output directories such as viogpu3d/objfre_* or viogpu3d/objchk_*.
    if any(p.startswith(('objfre_', 'objchk_', 'x64', 'Win32', 'ARM64')) for p in parts[1:-1]):
        return False
    return Path(norm).suffix.lower() in SOURCE_SUFFIXES


def scan_source_root(root_dir: Path) -> tuple[list[str], list[SafetyViolation]]:
    """Scan all target C/C++ files under `<root>/{viogpu3d,common}/`."""
    if not root_dir.is_dir():
        raise KernelSafetyCheckError(f'Source root directory not found: {root_dir}')

    files_scanned: list[str] = []
    violations: list[SafetyViolation] = []
    found_any_subdir = False

    for sub in TARGET_SUBDIRS:
        sub_dir = root_dir / sub
        if not sub_dir.is_dir():
            continue
        found_any_subdir = True
        for path in sorted(sub_dir.rglob('*')):
            if not path.is_file():
                continue
            rel = path.relative_to(root_dir).as_posix()
            if not _is_target_driver_relpath(rel):
                continue
            files_scanned.append(rel)
            text = path.read_text(encoding='utf-8', errors='replace')
            violations.extend(scan_source_text(text, rel))

    if not found_any_subdir:
        # Support passing a single custom directory directly (e.g. in tests or standalone runs).
        for path in sorted(root_dir.rglob('*')):
            if not path.is_file() or path.suffix.lower() not in SOURCE_SUFFIXES:
                continue
            rel = path.relative_to(root_dir).as_posix()
            files_scanned.append(rel)
            text = path.read_text(encoding='utf-8', errors='replace')
            violations.extend(scan_source_text(text, rel))

    violations.sort(key=lambda v: (v.path, v.line, v.rule))
    return files_scanned, violations


_DIFF_FILE_RE = re.compile(r'^\+\+\+\s+(?:b/)?(.+)$')
_HUNK_HDR_RE = re.compile(r'^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,(\d+))?\s+@@(.*)$')


def scan_unified_patch(patch_path: Path) -> tuple[list[str], list[SafetyViolation]]:
    """Scan added (`+`) and context (` `) lines for `viogpu3d/` & `common/` in a unified diff."""
    if not patch_path.is_file():
        raise KernelSafetyCheckError(f'Patch file not found: {patch_path}')

    text = patch_path.read_text(encoding='utf-8', errors='replace')
    file_hunks: dict[str, list[tuple[str, list[str], list[int]]]] = {}
    cur_file: str | None = None
    cur_hunk_hdr = ''
    cur_lines: list[str] = []
    cur_line_nums: list[int] = []
    new_line = 0

    def flush_hunk() -> None:
        nonlocal cur_lines, cur_line_nums
        if cur_file is not None and cur_lines:
            file_hunks.setdefault(cur_file, []).append((cur_hunk_hdr, cur_lines, cur_line_nums))
        cur_lines = []
        cur_line_nums = []

    for line in text.splitlines():
        if line.startswith('diff --git '):
            flush_hunk()
            cur_file = None
            continue
        fm = _DIFF_FILE_RE.match(line)
        if fm:
            flush_hunk()
            target = fm.group(1).strip()
            if target == '/dev/null':
                cur_file = None
            else:
                cur_file = target if _is_target_driver_relpath(target) else None
            continue
        if cur_file is None:
            continue
        hm = _HUNK_HDR_RE.match(line)
        if hm:
            flush_hunk()
            new_line = int(hm.group(1))
            cur_hunk_hdr = hm.group(3).strip()
            continue
        if not cur_hunk_hdr and new_line == 0:
            continue
        if line.startswith('+') and not line.startswith('+++'):
            cur_lines.append(line[1:])
            cur_line_nums.append(new_line)
            new_line += 1
        elif line.startswith(' '):
            cur_lines.append(line[1:])
            cur_line_nums.append(new_line)
            new_line += 1
        elif line.startswith('-') and not line.startswith('---'):
            continue
        elif line.startswith('\\ No newline'):
            continue

    flush_hunk()

    files_scanned = sorted(file_hunks.keys())
    violations: list[SafetyViolation] = []

    for rel_path in files_scanned:
        hunks = file_hunks[rel_path]
        driver_entry_first_line: int | None = None
        driver_entry_has_nx_optin = False

        for hdr, h_lines, h_nums in hunks:
            hunk_src = '\n'.join(h_lines) + '\n'
            # Run line- and expression-level checks per hunk with real new-file line numbers.
            violations.extend(
                scan_source_text(
                    hunk_src,
                    rel_path,
                    line_numbers=h_nums,
                    check_driver_entry_nx_optin=False,
                )
            )
            # Track whether DriverEntry appears across hunks of this file.
            stripped_hunk = strip_c_comments_and_literals(hunk_src)
            in_driver_entry_hunk = (
                'DriverEntry' in hdr
                or bool(_DRIVER_ENTRY_DEF_RE.search(stripped_hunk))
            )
            if in_driver_entry_hunk:
                if driver_entry_first_line is None:
                    dm = _DRIVER_ENTRY_DEF_RE.search(stripped_hunk)
                    if dm:
                        lidx = _line_number_at(stripped_hunk, dm.start())
                        driver_entry_first_line = h_nums[lidx - 1]
                    else:
                        driver_entry_first_line = h_nums[0]
                if re.search(r'\bDrvRtPoolNxOptIn\b', stripped_hunk):
                    driver_entry_has_nx_optin = True

        if driver_entry_first_line is not None and not driver_entry_has_nx_optin:
            violations.append(SafetyViolation(
                rule='MISSING_MODERN_POOL_NX_OPTIN',
                path=rel_path,
                line=driver_entry_first_line,
                message=(
                    'DriverEntry touched by patch does not opt modern builds into DrvRtPoolNxOptIn '
                    '(add guarded ExInitializeDriverRuntime(DrvRtPoolNxOptIn) or dynamic '
                    'MmGetSystemRoutineAddress opt-in)'
                ),
                snippet='DriverEntry',
            ))

    # Deduplicate in case overlapping hunks report the same rule/path/line.
    deduped: list[SafetyViolation] = []
    seen: set[tuple[str, str, int, str]] = set()
    for v in sorted(violations, key=lambda item: (item.path, item.line, item.rule)):
        key = (v.rule, v.path, v.line, v.message)
        if key not in seen:
            seen.add(key)
            deduped.append(v)

    return files_scanned, deduped


def load_baseline(path: Path) -> set[tuple[str, str, int]]:
    """Load an optional JSON baseline of known pre-existing `(rule, path, line)` entries."""
    try:
        raw = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, json.JSONDecodeError) as exc:
        raise KernelSafetyCheckError(f'Failed to load baseline {path}: {exc}') from exc

    items = raw.get('violations', raw) if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        raise KernelSafetyCheckError('Baseline file must be a JSON list or {"violations": [...]}')

    keys: set[tuple[str, str, int]] = set()
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            raise KernelSafetyCheckError(f'Baseline entry #{idx} must be a JSON object')
        rule = item.get('rule')
        rel = item.get('path')
        line = item.get('line')
        if not isinstance(rule, str) or not isinstance(rel, str) or not isinstance(line, int):
            raise KernelSafetyCheckError(f'Baseline entry #{idx} requires string rule/path and int line')
        keys.add((rule, rel, line))
    return keys


def run_safety_check(
    *,
    root: Path | None = None,
    patch: Path | None = None,
    baseline_path: Path | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Run kernel safety checks in `--root` or `--patch` mode (with CI auto-fallback)."""
    if root is not None and patch is not None:
        raise KernelSafetyCheckError('Specify at most one of --root or --patch')

    resolved_repo = repo_root or Path(__file__).resolve().parents[2]
    if root is not None:
        mode = 'root'
        target = str(root)
        files_scanned, all_violations = scan_source_root(root)
    elif patch is not None:
        mode = 'patch'
        target = str(patch)
        files_scanned, all_violations = scan_unified_patch(patch)
    else:
        default_root = resolved_repo / 'Source/Build/GPU-src/viogpu-wddm'
        default_patch = resolved_repo / 'Source/vendor/patches/viogpu-wddm-win7-wddm11.patch'
        if default_root.is_dir():
            mode = 'root'
            target = str(default_root)
            files_scanned, all_violations = scan_source_root(default_root)
        elif default_patch.is_file():
            mode = 'patch'
            target = str(default_patch)
            files_scanned, all_violations = scan_unified_patch(default_patch)
        else:
            raise KernelSafetyCheckError(
                f'Neither source root ({default_root}) nor canonical patch ({default_patch}) was found'
            )

    baseline_keys = load_baseline(baseline_path) if baseline_path is not None else set()
    active_violations: list[SafetyViolation] = []
    baselined_violations: list[SafetyViolation] = []
    for v in all_violations:
        if v.baseline_key() in baseline_keys:
            baselined_violations.append(v)
        else:
            active_violations.append(v)

    by_rule: dict[str, int] = {}
    for v in active_violations:
        by_rule[v.rule] = by_rule.get(v.rule, 0) + 1

    return {
        'mode': mode,
        'target': target,
        'files_scanned': files_scanned,
        'file_count': len(files_scanned),
        'violation_count': len(active_violations),
        'baselined_count': len(baselined_violations),
        'counts_by_rule': by_rule,
        'violations': [asdict(v) for v in active_violations],
        'baselined_violations': [asdict(v) for v in baselined_violations],
        'passed': len(active_violations) == 0,
    }


def format_report_text(report: dict[str, Any]) -> str:
    status = 'PASS' if report['passed'] else 'FAIL'
    lines = [
        f"[{status}] WDDM kernel safety check (mode={report['mode']}, target={report['target']}, "
        f"files={report['file_count']}, violations={report['violation_count']}, "
        f"baselined={report['baselined_count']})"
    ]
    for v in report['violations']:
        snip = f" | {v['snippet']}" if v['snippet'] else ''
        lines.append(f"  ERROR [{v['rule']}] {v['path']}:{v['line']}: {v['message']}{snip}")
    if report['baselined_violations']:
        lines.append(f"  Known baselined violations ({report['baselined_count']}):")
        for v in report['baselined_violations']:
            lines.append(f"    - [{v['rule']}] {v['path']}:{v['line']}: {v['message']}")
    return '\n'.join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='Static HVCI and multi-OS NX-pool safety checker for WDDM kernel driver sources.'
    )
    parser.add_argument('--root', type=Path, default=None, help='Path to viogpu-wddm source root')
    parser.add_argument('--patch', type=Path, default=None, help='Path to unified diff patch file')
    parser.add_argument('--baseline', type=Path, default=None, help='Optional JSON baseline of known violations')
    parser.add_argument('--json', action='store_true', help='Emit JSON report to stdout')
    args = parser.parse_args(argv)

    try:
        report = run_safety_check(root=args.root, patch=args.patch, baseline_path=args.baseline)
    except KernelSafetyCheckError as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_report_text(report))

    return 0 if report['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())
