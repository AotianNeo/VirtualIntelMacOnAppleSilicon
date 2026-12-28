#!/usr/bin/env python3
"""Fetch and cross-compile Wine Direct3D/DXGI conformance test EXEs on macOS.

Produces standalone Windows x86 and x64 executables targeting stock Windows 7 SP1
and Windows Vista (msvcrt.dll only — zero UCRT, zero MinGW runtime DLLs, zero
static D3DCOMPILER_*.dll or d3d12.dll imports).
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

if sys.version_info < (3, 12):
    candidates = [os.environ.get("VIM_BUILD_PYTHON", "")]
    candidates += [shutil.which(f"python3.{minor}") or "" for minor in (15, 14, 13, 12)]
    candidates += [
        str(Path(prefix) / f"opt/python@3.{minor}/bin/python3.{minor}")
        for prefix in ("/opt/homebrew", "/usr/local")
        for minor in (15, 14, 13, 12)
    ]
    for candidate in candidates:
        if not candidate or not Path(candidate).is_file():
            continue
        if (
            subprocess.run(
                [candidate, "-c", "import sys;sys.exit(sys.version_info<(3,12))"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ).returncode
            == 0
        ):
            os.execv(candidate, [candidate, *sys.argv])
    sys.exit("Building requires Python 3.12 or later.")


REPO_ROOT = Path(__file__).resolve().parents[2]
UPSTREAM_SOURCES_PATH = REPO_ROOT / "Source/vendor/upstream-sources.json"
DEFAULT_SRC_DIR = REPO_ROOT / "Source/Build/WineTests/wine"
DEFAULT_OBJ_DIR = REPO_ROOT / "Source/Build/WineTests/obj"
DEFAULT_OUT_DIR = REPO_ROOT / "Source/Build/Win7-Tests/wine"

ALL_SUITE_NAMES = ("d3d8", "d3d9", "d3d10core", "d3d10_1", "d3d11", "dxgi")

ARCH_PREFIXES = {
    "x86": "i686-w64-mingw32",
    "x64": "x86_64-w64-mingw32",
}

FORBIDDEN_IMPORT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Win10 UCRT api-set", re.compile(r"^api-ms-win-crt-", re.IGNORECASE)),
    ("Win10 UCRT base", re.compile(r"^ucrtbase", re.IGNORECASE)),
    ("MinGW libgcc runtime", re.compile(r"^libgcc_s", re.IGNORECASE)),
    ("MinGW libwinpthread runtime", re.compile(r"^libwinpthread", re.IGNORECASE)),
    ("MinGW libstdc++ runtime", re.compile(r"^libstdc\+\+", re.IGNORECASE)),
    ("Non-stock D3DCompiler DLL", re.compile(r"^d3dcompiler_", re.IGNORECASE)),
    ("Win10-only D3D12 DLL", re.compile(r"^d3d12\.dll$", re.IGNORECASE)),
)


@dataclass(frozen=True)
class SuiteSpec:
    name: str
    archs: tuple[str, ...]
    rel_dir: str
    sources: tuple[str, ...]
    modules: tuple[str, ...]
    libs: tuple[str, ...]
    defs: tuple[str, ...] = ()
    rc: str | None = None
    extra_ldflags: tuple[str, ...] = ()
    d3dcompiler_shim: bool = False
    cli_flags: tuple[str, ...] = ()
    expected_resources: tuple[str, ...] = ()
    expected_subsystem: str | None = None


SUITES: dict[str, SuiteSpec] = {
    "d3d8": SuiteSpec(
        name="d3d8",
        archs=("x86",),
        rel_dir="dlls/d3d8/tests",
        sources=("device.c", "stateblock.c", "visual.c"),
        modules=("device", "stateblock", "visual"),
        libs=("-ld3d8", "-luser32", "-lgdi32"),
    ),
    "d3d9": SuiteSpec(
        name="d3d9",
        archs=("x86", "x64"),
        rel_dir="dlls/d3d9/tests",
        sources=("d3d9ex.c", "device.c", "stateblock.c", "visual.c"),
        modules=("d3d9ex", "device", "stateblock", "visual"),
        libs=("-ld3d9", "-luser32", "-lgdi32"),
    ),
    "d3d10core": SuiteSpec(
        name="d3d10core",
        archs=("x86", "x64"),
        rel_dir="dlls/d3d10core/tests",
        sources=("d3d10core.c",),
        modules=("d3d10core",),
        libs=("-ld3d10", "-ldxgi", "-luser32"),
        cli_flags=("--validate", "--warp", "--adapter", "--single"),
    ),
    "d3d10_1": SuiteSpec(
        name="d3d10_1",
        archs=("x86", "x64"),
        rel_dir="dlls/d3d10_1/tests",
        sources=("d3d10_1.c", "../../d3dcompiler_43/tests/reflection.c"),
        modules=("d3d10_1", "reflection"),
        libs=("-ld3d10_1", "-luser32"),
        defs=("-DD3D_COMPILER_VERSION=0",),
    ),
    "d3d11": SuiteSpec(
        name="d3d11",
        archs=("x86", "x64"),
        rel_dir="dlls/d3d11/tests",
        sources=("d3d11.c",),
        modules=("d3d11",),
        libs=("-ld3d11", "-ldxgi", "-luser32", "-lgdi32", "-lntdll"),
        rc="resource.rc",
        d3dcompiler_shim=True,
        cli_flags=("--validate", "--warp", "--adapter", "--single"),
        expected_resources=("H264_FRAME0", "H264_FRAME1"),
    ),
    "dxgi": SuiteSpec(
        name="dxgi",
        archs=("x86", "x64"),
        rel_dir="dlls/dxgi/tests",
        sources=("dxgi.c",),
        modules=("dxgi",),
        libs=("-ld3d10_1", "-ldxgi", "-luser32"),
        extra_ldflags=("-Wl,--subsystem,console:5.2",),
        cli_flags=("--validate", "--warp", "--adapter", "--single"),
        expected_subsystem="5.2",
    ),
}


# Thread-safe dynamic loader for D3DCompile so d3d11_test never statically imports
# D3DCOMPILER_47.dll (missing on stock Windows 7 SP1 / Vista).
D3DCOMPILER_SHIM_C = r"""/* Thread-safe dynamic D3DCompile shim for stock Win7/Vista compatibility. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3dcompiler.h>

typedef HRESULT (WINAPI *PFN_D3DCompile)(
    LPCVOID pSrcData, SIZE_T SrcDataSize, LPCSTR pSourceName,
    const D3D_SHADER_MACRO *pDefines, ID3DInclude *pInclude,
    LPCSTR pEntrypoint, LPCSTR pTarget, UINT Flags1, UINT Flags2,
    ID3DBlob **ppCode, ID3DBlob **ppErrorMsgs);

static INIT_ONCE g_d3dcompiler_once = INIT_ONCE_STATIC_INIT;
static PFN_D3DCompile g_pfn_d3dcompile = NULL;

static BOOL CALLBACK init_d3dcompile_once(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    static const char *const dlls[] = {
        "d3dcompiler_47.dll",
        "d3dcompiler_43.dll",
        "d3dcompiler_42.dll",
    };
    unsigned int i;

    (void)once;
    (void)param;
    (void)ctx;

    for (i = 0; i < sizeof(dlls) / sizeof(dlls[0]); ++i)
    {
        HMODULE mod = LoadLibraryA(dlls[i]);
        if (mod)
        {
            PFN_D3DCompile pfn = (PFN_D3DCompile)GetProcAddress(mod, "D3DCompile");
            if (pfn)
            {
                g_pfn_d3dcompile = pfn;
                break;
            }
            FreeLibrary(mod);
        }
    }
    return TRUE;
}

HRESULT WINAPI D3DCompile(
    LPCVOID pSrcData, SIZE_T SrcDataSize, LPCSTR pSourceName,
    const D3D_SHADER_MACRO *pDefines, ID3DInclude *pInclude,
    LPCSTR pEntrypoint, LPCSTR pTarget, UINT Flags1, UINT Flags2,
    ID3DBlob **ppCode, ID3DBlob **ppErrorMsgs)
{
    InitOnceExecuteOnce(&g_d3dcompiler_once, init_d3dcompile_once, NULL, NULL);
    if (!g_pfn_d3dcompile)
        return E_NOTIMPL;
    return g_pfn_d3dcompile(pSrcData, SrcDataSize, pSourceName, pDefines, pInclude,
                            pEntrypoint, pTarget, Flags1, Flags2, ppCode, ppErrorMsgs);
}
"""


# Minimal winternl.h overlay providing Wine's TEB64/PEB64/GdiBatchCount layout
# used solely by dlls/d3d8/tests/visual.c to detect Wine's new-WoW64 mode.
WINTERNL_COMPAT_H = r"""#ifndef __VAG_WINTERNL_COMPAT_H
#define __VAG_WINTERNL_COMPAT_H
#include_next <winternl.h>
#include <windows.h>

typedef struct _PEB64 {
    BYTE _pad[0x18];
    ULONG64 LdrData;
} PEB64;

typedef struct _TEB64 {
    BYTE _pad[0x60];
    ULONG64 Peb;
} TEB64;

#ifdef __i386__
typedef struct _WINETEST_TEB32_COMPAT {
    BYTE _pad[0xf70];
    ULONG GdiBatchCount;
} WINETEST_TEB32_COMPAT;

static inline WINETEST_TEB32_COMPAT *winetest_nt_current_teb_compat(void)
{
    /* Only Wine's new-WoW64 stores a TEB64* in TEB32.GdiBatchCount; on native
       Windows GdiBatchCount is an integer batch count, never a pointer. */
    static WINETEST_TEB32_COMPAT zero_teb = { {0}, 0 };
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (ntdll && GetProcAddress(ntdll, "wine_server_call"))
        return (WINETEST_TEB32_COMPAT *)NtCurrentTeb();
    return &zero_teb;
}
#define NtCurrentTeb() winetest_nt_current_teb_compat()
#endif
#endif
"""


def run_capture(cmd: list[str], cwd: Path | None = None) -> tuple[int, str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return proc.returncode, proc.stdout


def run_checked(cmd: list[str], cwd: Path | None = None, echo: bool = False) -> str:
    if echo:
        print(f"+ {' '.join(cmd)}", flush=True)
    rc, out = run_capture(cmd, cwd=cwd)
    if rc != 0:
        raise RuntimeError(f"Command failed (rc={rc}): {' '.join(cmd)}\n{out}")
    return out


def load_wine_source_spec() -> dict:
    data = json.loads(UPSTREAM_SOURCES_PATH.read_text(encoding="utf-8"))
    if "wine_tests" not in data:
        raise KeyError(f"'wine_tests' entry missing from {UPSTREAM_SOURCES_PATH}")
    return data["wine_tests"]


def detect_mingw_bin() -> Path:
    candidates: list[Path] = []
    brew = shutil.which("brew")
    if brew:
        rc, out = run_capture([brew, "--prefix"])
        if rc == 0 and out.strip():
            candidates.append(Path(out.strip()) / "bin")
    candidates.extend([Path("/opt/homebrew/bin"), Path("/usr/local/bin")])
    gcc_in_path = shutil.which("x86_64-w64-mingw32-gcc")
    if gcc_in_path:
        candidates.append(Path(gcc_in_path).resolve().parent)

    required_tools = (
        "i686-w64-mingw32-gcc",
        "i686-w64-mingw32-dlltool",
        "i686-w64-mingw32-windres",
        "i686-w64-mingw32-objdump",
        "x86_64-w64-mingw32-gcc",
        "x86_64-w64-mingw32-dlltool",
        "x86_64-w64-mingw32-windres",
        "x86_64-w64-mingw32-objdump",
        "x86_64-w64-mingw32-widl",
    )
    for d in candidates:
        if all((d / tool).is_file() for tool in required_tools):
            return d
    raise FileNotFoundError(
        "Complete Homebrew mingw-w64 toolchain (i686 + x86_64 gcc/dlltool/windres/objdump/widl) "
        "not found. Install via: brew install mingw-w64"
    )


def ensure_wine_checkout(src_dir: Path, spec: dict, skip_fetch: bool) -> str:
    url = spec["url"]
    commit = spec["commit"]
    ref = spec.get("tag") or spec.get("branch") or commit
    sparse_paths = ["/" + p.lstrip("/") for p in spec["sparse_paths"]]

    if skip_fetch:
        if not (src_dir / "include/wine/test.h").is_file():
            raise FileNotFoundError(
                f"--skip-fetch specified, but Wine sources not found at {src_dir}"
            )
        rc, head = run_capture(["git", "rev-parse", "HEAD"], cwd=src_dir)
        actual = head.strip() if rc == 0 else "unknown"
        if actual != commit:
            print(
                f"WARNING: --skip-fetch checkout at {src_dir} is {actual} (pinned: {commit})",
                flush=True,
            )
        return actual

    src_dir.parent.mkdir(parents=True, exist_ok=True)
    need_clone = not (src_dir / ".git").exists()
    if need_clone:
        if src_dir.exists():
            shutil.rmtree(src_dir)
        print(f"Fetching Wine ({ref}, {commit[:12]}) into {src_dir} ...", flush=True)
        run_checked(
            [
                "git",
                "clone",
                "--depth",
                "1",
                "--branch",
                ref,
                "--filter=blob:none",
                "--sparse",
                url,
                str(src_dir),
            ],
            echo=True,
        )
        run_checked(["git", "sparse-checkout", "set", "--no-cone", *sparse_paths], cwd=src_dir, echo=True)

    actual = run_checked(["git", "rev-parse", "HEAD"], cwd=src_dir).strip()
    if actual != commit:
        print(f"Updating Wine checkout {actual[:12]} -> {commit[:12]} ...", flush=True)
        run_checked(["git", "fetch", "--depth", "1", "origin", commit], cwd=src_dir, echo=True)
        run_checked(["git", "checkout", "--force", commit], cwd=src_dir, echo=True)
        actual = run_checked(["git", "rev-parse", "HEAD"], cwd=src_dir).strip()
        if actual != commit:
            raise RuntimeError(f"Expected Wine commit {commit}, got {actual}")

    # Ensure sparse paths are always synchronized (handles newly added sparse entries).
    missing = [p for p in spec["sparse_paths"] if not (src_dir / p).exists()]
    if missing:
        run_checked(["git", "sparse-checkout", "set", "--no-cone", *sparse_paths], cwd=src_dir, echo=True)

    return actual


def write_if_changed(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file() and path.read_text(encoding="utf-8") == content:
        return
    path.write_text(content, encoding="utf-8")


def generate_d3d9on12_header(mingw_bin: Path, wine_dir: Path, gen_inc: Path) -> None:
    gen_inc.mkdir(parents=True, exist_ok=True)
    idl = wine_dir / "include/d3d9on12.idl"
    hdr = gen_inc / "d3d9on12.h"
    if hdr.is_file() and hdr.stat().st_mtime >= idl.stat().st_mtime:
        return
    run_checked(
        [
            str(mingw_bin / "x86_64-w64-mingw32-widl"),
            "-h",
            "-I",
            str(wine_dir / "include"),
            "-o",
            str(hdr),
            str(idl),
        ]
    )


def generate_d3d10_1_implibs(mingw_bin: Path, wine_dir: Path, obj_dir: Path) -> None:
    spec_path = wine_dir / "dlls/d3d10_1/d3d10_1.spec"
    exports_x64: list[str] = []
    exports_x86: list[str] = []
    for raw_line in spec_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        m = re.match(r"^@\s+stdcall\s+([A-Za-z0-9_]+)\(([^)]*)\)", line)
        if not m:
            continue
        func_name = m.group(1)
        args_str = m.group(2).strip()
        args = args_str.split() if args_str else []
        arg_bytes = sum(8 if a in ("int64", "double") else 4 for a in args)
        exports_x64.append(func_name)
        exports_x86.append(f"{func_name}@{arg_bytes}")

    for arch, exports in (("x64", exports_x64), ("x86", exports_x86)):
        libdir = obj_dir / f"lib_{arch}"
        libdir.mkdir(parents=True, exist_ok=True)
        def_path = libdir / "d3d10_1.def"
        lib_path = libdir / "libd3d10_1.a"
        def_text = "LIBRARY d3d10_1.dll\nEXPORTS\n" + "\n".join(exports) + "\n"
        write_if_changed(def_path, def_text)
        if lib_path.is_file() and lib_path.stat().st_mtime >= def_path.stat().st_mtime:
            continue
        cmd = [
            str(mingw_bin / f"{ARCH_PREFIXES[arch]}-dlltool"),
            "-d",
            str(def_path),
            "-l",
            str(lib_path),
        ]
        if arch == "x86":
            cmd.insert(1, "-k")
        run_checked(cmd)


def generate_testlist(path: Path, modules: tuple[str, ...]) -> None:
    decls = "\n".join(f"extern void func_{mod}(void);" for mod in modules)
    entries = "\n".join(f'    {{ "{mod}", func_{mod} }},' for mod in modules)
    content = (
        "/* Automatically generated by build-wine-dx-tests.py */\n"
        "#define WIN32_LEAN_AND_MEAN\n"
        "#include <windows.h>\n\n"
        "#define STANDALONE\n"
        '#include "wine/test.h"\n\n'
        f"{decls}\n\n"
        "const struct test winetest_testlist[] =\n"
        "{\n"
        f"{entries}\n"
        "    { 0, 0 }\n"
        "};\n"
    )
    write_if_changed(path, content)


def compile_winecrt0_debug(mingw_bin: Path, wine_dir: Path, obj_dir: Path, arch: str) -> Path:
    src = wine_dir / "dlls/winecrt0/debug.c"
    obj = obj_dir / f"winecrt0_debug_{arch}.o"
    obj.parent.mkdir(parents=True, exist_ok=True)
    cc = str(mingw_bin / f"{ARCH_PREFIXES[arch]}-gcc")
    run_checked(
        [
            cc,
            "-c",
            str(src),
            "-o",
            str(obj),
            "-mcrtdll=msvcrt-os",
            "-O2",
            "-D__WINE_PE_BUILD",
            "-D__WINESRC__",
            "-DDECLSPEC_EXPORT=",
            "-DARRAY_SIZE(x)=(sizeof(x)/sizeof((x)[0]))",
            "-idirafter",
            str(wine_dir / "include"),
        ]
    )
    return obj


def inspect_and_audit_exe(
    mingw_bin: Path, exe: Path, arch: str, suite: SuiteSpec
) -> dict:
    objdump = str(mingw_bin / f"{ARCH_PREFIXES[arch]}-objdump")
    out = run_checked([objdump, "-p", str(exe)])

    imports: dict[str, list[str]] = {}
    cur_dll: str | None = None
    major_subsys: int | None = None
    minor_subsys: int | None = None
    rsrc_names: set[str] = set()

    for line in out.splitlines():
        m_maj = re.match(r"^\s*MajorSubsystemVersion\s+(\d+)", line)
        if m_maj:
            major_subsys = int(m_maj.group(1))
        m_min = re.match(r"^\s*MinorSubsystemVersion\s+(\d+)", line)
        if m_min:
            minor_subsys = int(m_min.group(1))
        m_rsrc = re.search(r"Entry:\s+name:.*?\]:\s*([A-Za-z0-9_]+),", line)
        if m_rsrc:
            rsrc_names.add(m_rsrc.group(1))

        s = line.strip()
        if s.startswith("DLL Name:"):
            cur_dll = s.split("DLL Name:", 1)[1].strip()
            imports.setdefault(cur_dll, [])
        elif cur_dll and s:
            parts = s.split()
            if len(parts) >= 4 and len(parts[0]) == 8 and parts[0].isalnum():
                imports[cur_dll].append(parts[3])
        elif not s:
            cur_dll = None

    violations: list[str] = []
    for dll in imports:
        for reason, pat in FORBIDDEN_IMPORT_PATTERNS:
            if pat.search(dll):
                violations.append(f"{dll} ({reason})")

    if violations:
        raise RuntimeError(
            f"IMPORT AUDIT FAILED for {exe.name}: forbidden DLL imports detected: "
            + ", ".join(violations)
        )

    for expected_res in suite.expected_resources:
        if expected_res not in rsrc_names:
            raise RuntimeError(
                f"RESOURCE AUDIT FAILED for {exe.name}: missing RCDATA '{expected_res}' "
                f"(found: {sorted(rsrc_names)})"
            )

    subsystem_str = (
        f"{major_subsys}.{minor_subsys}"
        if major_subsys is not None and minor_subsys is not None
        else "unknown"
    )
    if suite.expected_subsystem and subsystem_str != suite.expected_subsystem:
        raise RuntimeError(
            f"SUBSYSTEM AUDIT FAILED for {exe.name}: expected {suite.expected_subsystem}, "
            f"got {subsystem_str}"
        )

    sha256 = hashlib.sha256(exe.read_bytes()).hexdigest()
    sorted_imports = {dll: sorted(syms) for dll, syms in sorted(imports.items())}

    return {
        "name": exe.name,
        "suite": suite.name,
        "arch": arch,
        "path": exe.name,
        "size_bytes": exe.stat().st_size,
        "sha256": sha256,
        "modules": list(suite.modules),
        "cli_flags": list(suite.cli_flags),
        "supports_warp": "--warp" in suite.cli_flags,
        "supports_single": "--single" in suite.cli_flags,
        "subsystem": subsystem_str,
        "resources": sorted(rsrc_names),
        "dll_imports": list(sorted_imports.keys()),
        "imports": sorted_imports,
    }


def build_target(
    mingw_bin: Path,
    wine_dir: Path,
    obj_dir: Path,
    out_dir: Path,
    gen_inc: Path,
    shim_c: Path,
    suite: SuiteSpec,
    arch: str,
) -> tuple[dict, float]:
    t0 = time.monotonic()
    prefix = ARCH_PREFIXES[arch]
    cc = str(mingw_bin / f"{prefix}-gcc")
    windres = str(mingw_bin / f"{prefix}-windres")

    suite_dir = wine_dir / suite.rel_dir
    suite_obj_dir = obj_dir / f"{suite.name}_{arch}"
    suite_obj_dir.mkdir(parents=True, exist_ok=True)

    testlist_c = suite_obj_dir / "testlist.c"
    generate_testlist(testlist_c, suite.modules)

    cflags = [
        "-mcrtdll=msvcrt-os",
        "-O2",
        "-include",
        "stddef.h",
        "-DWINVER=0x0A00",
        "-D_WIN32_WINNT=0x0A00",
        "-DCDECL=__cdecl",
        "-DDECLSPEC_EXPORT=",
        "-D__WINE_USE_MSVCRT",
        "-D__WINESRC__",
        "-DWIDL_C_INLINE_WRAPPERS",
        "-Wno-format",
        "-Wno-unused-function",
        "-Wno-incompatible-pointer-types",
        "-Wno-discarded-qualifiers",
        "-I",
        str(suite_dir),
        "-I",
        str(gen_inc),
        "-idirafter",
        str(wine_dir / "include"),
        *suite.defs,
    ]

    objs = [str(obj_dir / f"winecrt0_debug_{arch}.o")]
    c_inputs = [suite_dir / s for s in suite.sources] + [testlist_c]
    if suite.d3dcompiler_shim:
        c_inputs.append(shim_c)

    for idx, src in enumerate(c_inputs):
        obj = suite_obj_dir / f"{idx:02d}_{src.stem}.o"
        run_checked([cc, "-c", str(src), "-o", str(obj), *cflags])
        objs.append(str(obj))

    if suite.rc:
        rc_obj = suite_obj_dir / "resource.res.o"
        run_checked(
            [
                windres,
                "-I",
                str(suite_dir),
                "-i",
                str(suite_dir / suite.rc),
                "-o",
                str(rc_obj),
            ]
        )
        objs.append(str(rc_obj))

    exe = out_dir / f"{suite.name}_test_{arch}.exe"
    tmp_exe = suite_obj_dir / f"{suite.name}_test_{arch}.exe"
    run_checked(
        [
            cc,
            "-mcrtdll=msvcrt-os",
            "-static-libgcc",
            "-Wl,-s",
            "-o",
            str(tmp_exe),
            *objs,
            f"-L{obj_dir / f'lib_{arch}'}",
            *suite.libs,
            *suite.extra_ldflags,
        ]
    )

    # Audit BEFORE publishing into out_dir so a failing binary never lands as valid output.
    entry = inspect_and_audit_exe(mingw_bin, tmp_exe, arch, suite)
    shutil.move(str(tmp_exe), str(exe))
    return entry, time.monotonic() - t0


def gcc_version_line(cc: Path) -> str:
    rc, out = run_capture([str(cc), "--version"])
    return out.splitlines()[0].strip() if rc == 0 and out else "unknown"


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build standalone Wine Direct3D/DXGI test EXEs for Windows 7 SP1 & Vista."
    )
    parser.add_argument(
        "--src-dir",
        type=Path,
        default=DEFAULT_SRC_DIR,
        help=f"Wine sparse checkout directory (default: {DEFAULT_SRC_DIR})",
    )
    parser.add_argument(
        "--obj-dir",
        type=Path,
        default=DEFAULT_OBJ_DIR,
        help=f"Intermediate object/import-lib directory (default: {DEFAULT_OBJ_DIR})",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT_DIR,
        help=f"Output directory for EXEs and manifest.json (default: {DEFAULT_OUT_DIR})",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=max(1, os.cpu_count() or 4),
        help="Maximum parallel build jobs (default: CPU count)",
    )
    parser.add_argument(
        "--skip-fetch",
        action="store_true",
        help="Do not clone/fetch Wine; use existing --src-dir as-is",
    )
    parser.add_argument(
        "--suites",
        default=",".join(ALL_SUITE_NAMES),
        help=f"Comma-separated suites to build (default: {','.join(ALL_SUITE_NAMES)})",
    )
    parser.add_argument(
        "--clean",
        action="store_true",
        help="Remove --obj-dir before building",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    t_start = time.monotonic()
    args = parse_args(argv)

    requested_suites = [s.strip() for s in args.suites.split(",") if s.strip()]
    unknown = [s for s in requested_suites if s not in SUITES]
    if unknown:
        sys.stderr.write(
            f"Unknown suite(s): {', '.join(unknown)}. Valid: {', '.join(ALL_SUITE_NAMES)}\n"
        )
        return 2
    if not requested_suites:
        sys.stderr.write("No suites selected.\n")
        return 2

    spec = load_wine_source_spec()
    mingw_bin = detect_mingw_bin()
    src_dir = args.src_dir.resolve()
    obj_dir = args.obj_dir.resolve()
    out_dir = args.out_dir.resolve()

    if args.clean and obj_dir.exists():
        shutil.rmtree(obj_dir)

    actual_commit = ensure_wine_checkout(src_dir, spec, skip_fetch=args.skip_fetch)
    out_dir.mkdir(parents=True, exist_ok=True)
    obj_dir.mkdir(parents=True, exist_ok=True)

    gen_inc = obj_dir / "gen_inc"
    generate_d3d9on12_header(mingw_bin, src_dir, gen_inc)
    write_if_changed(gen_inc / "winternl.h", WINTERNL_COMPAT_H)
    generate_d3d10_1_implibs(mingw_bin, src_dir, obj_dir)

    shim_c = obj_dir / "d3dcompiler_shim.c"
    write_if_changed(shim_c, D3DCOMPILER_SHIM_C)

    jobs: list[tuple[SuiteSpec, str]] = [
        (SUITES[name], arch) for name in requested_suites for arch in SUITES[name].archs
    ]
    needed_archs = sorted({arch for _, arch in jobs})
    for arch in needed_archs:
        compile_winecrt0_debug(mingw_bin, src_dir, obj_dir, arch)

    print(
        f"Building {len(jobs)} Wine ({spec.get('tag', actual_commit[:12])}) test EXEs "
        f"with {min(args.jobs, len(jobs))} workers -> {out_dir}",
        flush=True,
    )

    entries: list[dict] = []
    with ThreadPoolExecutor(max_workers=max(1, min(args.jobs, len(jobs)))) as pool:
        futures = [
            pool.submit(
                build_target,
                mingw_bin,
                src_dir,
                obj_dir,
                out_dir,
                gen_inc,
                shim_c,
                suite,
                arch,
            )
            for suite, arch in jobs
        ]
        for fut in futures:
            entry, dt = fut.result()
            entries.append(entry)
            print(
                f"  [OK] {entry['name']:24s} ({dt:5.2f}s, {entry['size_bytes']/1024:7.1f} KiB) "
                f"DLLs={','.join(entry['dll_imports'])}",
                flush=True,
            )

    manifest = {
        "schema_version": 1,
        "wine_url": spec["url"],
        "wine_tag": spec.get("tag") or spec.get("branch"),
        "wine_commit": actual_commit,
        "built_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "toolchain": {
            "mingw_bin": str(mingw_bin),
            "x86_cc": gcc_version_line(mingw_bin / "i686-w64-mingw32-gcc"),
            "x64_cc": gcc_version_line(mingw_bin / "x86_64-w64-mingw32-gcc"),
            "crt": "msvcrt-os",
        },
        "binaries": entries,
    }
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    total_bytes = sum(e["size_bytes"] for e in entries)
    print(
        f"Done: {len(entries)}/{len(jobs)} EXEs built & import-audited "
        f"({total_bytes / (1024 * 1024):.2f} MiB total) in {time.monotonic() - t_start:.2f}s.\n"
        f"Manifest: {manifest_path}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
