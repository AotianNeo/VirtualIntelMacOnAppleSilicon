#!/usr/bin/env python3
"""Compute split GitHub Actions cache keys shared across PR, release, and cache-warmer workflows."""
from __future__ import annotations

import argparse
import ast
import glob
import hashlib
import json
from pathlib import Path
import sys

GPU_MANIFEST_KEYS = (
    "webkit_angle",
    "libepoxy",
    "dxmt",
    "d3dmetal_native",
    "virglrenderer",
    "kosmickrisp_sdk",
    "zydis",
)
VTPM_MANIFEST_KEYS = ("libtpms", "swtpm")

GPU_RUNTIME_FUNCS = (
    "run",
    "detect_brew_prefix",
    "detect_llvm15",
    "ensure_repo",
    "gpu_outputs_ready",
    "build_angle",
    "ensure_pyyaml_env",
    "meson_build_install",
    "detect_kosmickrisp_dylib",
    "stage_kosmickrisp",
)
GPU_MAIN_IF_VARS = (
    "want_angle",
    "want_epoxy",
    "want_dxmt",
    "want_d3dmetal",
    "want_virgl",
)

VTPM_RUNTIME_FUNCS = (
    "run",
    "detect_brew_prefix",
    "ensure_repo",
    "detect_openssl_prefix",
    "detect_glibtoolize",
    "vtpm_outputs_ready",
    "build_vtpm",
)
VTPM_MAIN_IF_VARS = ("want_vtpm",)

WIN_WDK_CACHE_KEY = "windows-2022-wdk-22621-km-x86-kmdf19-v2"
WIN_YY_THUNKS_CACHE_KEY = "windows-2022-yy-thunks-v1.2.3"


def _extract_runtime_slice(
    script_path: Path,
    func_names: tuple[str, ...],
    main_if_vars: tuple[str, ...],
) -> bytes:
    """Return a canonical AST fingerprint for selected functions/blocks of build-host-runtime.py.

    Fails closed to hashing the entire script if any expected function or main() guard
    cannot be resolved (e.g., after a refactor), so cache keys can never stay falsely warm.
    """
    raw = script_path.read_bytes()
    try:
        tree = ast.parse(raw.decode("utf-8"), filename=str(script_path))
    except (UnicodeDecodeError, SyntaxError):
        return b"FULL\0" + raw

    top_funcs = {
        node.name: node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
    }
    if any(name not in top_funcs for name in func_names) or "main" not in top_funcs:
        return b"FULL\0" + raw

    main_ifs: dict[str, list[ast.If]] = {var: [] for var in main_if_vars}
    for stmt in top_funcs["main"].body:
        if isinstance(stmt, ast.If) and isinstance(stmt.test, ast.Name) and stmt.test.id in main_ifs:
            main_ifs[stmt.test.id].append(stmt)
    if any(not nodes for nodes in main_ifs.values()):
        return b"FULL\0" + raw

    parts: list[bytes] = [b"AST\0"]
    for name in func_names:
        parts.append(name.encode("utf-8") + b"\0")
        parts.append(ast.dump(top_funcs[name], include_attributes=False).encode("utf-8") + b"\0")
    for var in main_if_vars:
        parts.append(var.encode("utf-8") + b"\0")
        for node in main_ifs[var]:
            parts.append(ast.dump(node, include_attributes=False).encode("utf-8") + b"\0")
    return b"".join(parts)


def _collect_manifest_patches(manifest: dict, keys: tuple[str, ...]) -> list[str]:
    paths: set[str] = set()
    for key in keys:
        entry = manifest.get(key)
        if not isinstance(entry, dict):
            continue
        single = entry.get("patch")
        if isinstance(single, str) and single.strip():
            paths.add(single.strip())
        multi = entry.get("patches")
        if isinstance(multi, list):
            for item in multi:
                if isinstance(item, str) and item.strip():
                    paths.add(item.strip())
    return sorted(paths)


def _hash_files(h: "hashlib._Hash", repo_root: Path, rel_paths: list[str]) -> None:
    for rel in rel_paths:
        p = repo_root / rel
        if p.is_file():
            h.update(b"\0" + rel.encode("utf-8") + b"\0")
            h.update(p.read_bytes())


def compute_cache_keys(repo_root: Path, runner: str) -> dict[str, str]:
    manifest_path = repo_root / "Source/vendor/upstream-sources.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    runtime_script = repo_root / "Source/scripts/build-host-runtime.py"

    # 1. macOS GPU + Zydis key (ANGLE, libepoxy, DXMT, d3dmetal-native, virglrenderer, zydis)
    h_gpu = hashlib.sha256()
    gpu_slice = {k: manifest[k] for k in GPU_MANIFEST_KEYS if k in manifest}
    h_gpu.update(json.dumps(gpu_slice, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    h_gpu.update(b"\0runtime-gpu\0")
    h_gpu.update(_extract_runtime_slice(runtime_script, GPU_RUNTIME_FUNCS, GPU_MAIN_IF_VARS))
    gpu_patches = sorted(
        {
            *_collect_manifest_patches(manifest, GPU_MANIFEST_KEYS),
            *(
                str(Path(p).relative_to(repo_root))
                for pattern in (
                    "Source/vendor/patches/dxmt-*.patch",
                    "Source/vendor/patches/d3dmetal-native-*.patch",
                    "Source/vendor/patches/virglrenderer-*.patch",
                )
                for p in glob.glob(str(repo_root / pattern))
            ),
        }
    )
    _hash_files(h_gpu, repo_root, ["Source/scripts/prepare-zydis.py", *gpu_patches])

    # 2. macOS vTPM key (libtpms, swtpm) — completely independent from GPU & QEMU
    h_vtpm = hashlib.sha256()
    vtpm_slice = {k: manifest[k] for k in VTPM_MANIFEST_KEYS if k in manifest}
    h_vtpm.update(json.dumps(vtpm_slice, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    h_vtpm.update(b"\0runtime-vtpm\0")
    h_vtpm.update(_extract_runtime_slice(runtime_script, VTPM_RUNTIME_FUNCS, VTPM_MAIN_IF_VARS))
    vtpm_patches = sorted(
        {
            *_collect_manifest_patches(manifest, VTPM_MANIFEST_KEYS),
            *(
                str(Path(p).relative_to(repo_root))
                for pattern in (
                    "Source/vendor/patches/libtpms-*.patch",
                    "Source/vendor/patches/swtpm-*.patch",
                )
                for p in glob.glob(str(repo_root / pattern))
            ),
        }
    )
    _hash_files(h_vtpm, repo_root, vtpm_patches)

    # 3. macOS USB passthrough deps key (libusb + usbredir) — independent from GPU & vTPM
    scripts_dir = str(repo_root / "Source/scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import build_usb_deps
    usb_fp = build_usb_deps.compute_usb_deps_fingerprint(repo_root / "Source")

    # 4. Windows driver build dependency keys
    winfsp_ver = str(manifest["winfsp_msi"]["version"]).strip()
    if not winfsp_ver:
        raise ValueError("Missing winfsp_msi.version in Source/vendor/upstream-sources.json")

    return {
        "gpu_key": f"{runner}-gpu-v2-{h_gpu.hexdigest()}",
        "vtpm_key": f"{runner}-vtpm-v2-{h_vtpm.hexdigest()}",
        "usb_key": f"{runner}-usb-v1-{usb_fp}",
        "win_wdk_key": WIN_WDK_CACHE_KEY,
        "win_winfsp_key": f"windows-2022-winfsp-{winfsp_ver}",
        "win_yy_thunks_key": WIN_YY_THUNKS_CACHE_KEY,
    }


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", default="xcode-27", help="macOS runner label prefix for cache keys")
    parser.add_argument("--repo-root", type=Path, default=repo_root, help="Repository root directory")
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of KEY=VALUE lines")
    args = parser.parse_args(argv)

    keys = compute_cache_keys(args.repo_root.resolve(), args.runner.strip() or "xcode-27")
    if args.json:
        print(json.dumps(keys, indent=2, sort_keys=True))
    else:
        for k, v in keys.items():
            print(f"{k}={v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
