#!/usr/bin/env python3
"""Build and run live HVDBT execution tests for stock vm3dmp.sys VSyncThreadProc Split-R/X fix."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lib", type=Path, default=None, help="Path to libEngine.a")
    args = parser.parse_args()

    here = Path(__file__).resolve().parent
    hv = here.parent
    repo = hv.parent

    if args.lib is not None:
        lib_engine = args.lib
        if not lib_engine.is_file():
            sys.exit(f"libEngine.a not found at {lib_engine}")
    else:
        candidates = [
            hv / ".build/release/libEngine.a",
            repo / "Build/HybridEngine/Package/.build/release/libEngine.a",
        ]
        lib_engine = next((p for p in candidates if p.is_file()), None)
        if lib_engine is None:
            sys.exit("libEngine.a not found; build Engine first")

    swiftc = subprocess.check_output(["xcrun", "--find", "swiftc"], text=True).strip()
    swift_libs = Path(swiftc).resolve().parent.parent / "lib/swift/macosx"

    with tempfile.TemporaryDirectory(prefix="hvdbt-vm3d-vsync-") as td:
        exe = Path(td) / "test-vm3d-vsync-quirk"
        aot_file = Path(td) / "aot.cache"
        subprocess.run([
            "xcrun", "clang", "-O2", "-Wall", "-Wextra", "-Werror",
            "-target", "arm64-apple-macosx11.0",
            "-I", str(hv / "Sources/CEngine/include"),
            str(here / "test-vm3d-vsync-quirk.c"),
            str(lib_engine),
            "-lc++",
            "-L", str(swift_libs), "-L/usr/lib/swift",
            "-lswiftCompatibility56", "-lswiftCompatibilityConcurrency",
            "-Wl,-rpath,/usr/lib/swift",
            "-framework", "Foundation", "-framework", "Hypervisor",
            "-o", str(exe),
        ], check=True)
        subprocess.run([
            "codesign", "--force", "--sign", "-",
            "--entitlements", str(hv / "Engine.entitlements"),
            str(exe),
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        plan = [
            (1, {"LC_HVDBT_DSE_COMPAT": "0"}, ["LC_HVDBT_VM3D_VSYNC_FIX", "LC_HVDBT_AOT_CACHE"]),
            (2, {"LC_HVDBT_DSE_COMPAT": "0"}, ["LC_HVDBT_VM3D_VSYNC_FIX", "LC_HVDBT_AOT_CACHE"]),
            (3, {"LC_HVDBT_DSE_COMPAT": "0"}, ["LC_HVDBT_VM3D_VSYNC_FIX", "LC_HVDBT_AOT_CACHE"]),
            (4, {"LC_HVDBT_DSE_COMPAT": "0"}, ["LC_HVDBT_VM3D_VSYNC_FIX", "LC_HVDBT_AOT_CACHE"]),
            (5, {"LC_HVDBT_DSE_COMPAT": "0"}, ["LC_HVDBT_VM3D_VSYNC_FIX", "LC_HVDBT_AOT_CACHE"]),
            (6, {"LC_HVDBT_DSE_COMPAT": "0"}, ["LC_HVDBT_VM3D_VSYNC_FIX", "LC_HVDBT_AOT_CACHE"]),
            (7, {"LC_HVDBT_DSE_COMPAT": "0"}, ["LC_HVDBT_VM3D_VSYNC_FIX", "LC_HVDBT_AOT_CACHE"]),
            (8, {"LC_HVDBT_DSE_COMPAT": "0"}, ["LC_HVDBT_VM3D_VSYNC_FIX", "LC_HVDBT_AOT_CACHE"]),
            (9, {"LC_HVDBT_DSE_COMPAT": "0", "LC_HVDBT_VM3D_VSYNC_FIX": "0"}, ["LC_HVDBT_AOT_CACHE"]),
            (10, {"LC_HVDBT_DSE_COMPAT": "0", "LC_HVDBT_VM3D_VSYNC_FIX": "0"}, ["LC_HVDBT_AOT_CACHE"]),
            (11, {"LC_HVDBT_DSE_COMPAT": "0", "LC_HVDBT_VM3D_VSYNC_FIX": "0", "LC_HVDBT_AOT_CACHE": str(aot_file)}, []),
            (12, {"LC_HVDBT_DSE_COMPAT": "0", "LC_HVDBT_AOT_CACHE": str(aot_file)}, ["LC_HVDBT_VM3D_VSYNC_FIX"]),
        ]
        for case_id, overrides, unset_keys in plan:
            env = os.environ.copy()
            for k in unset_keys:
                env.pop(k, None)
            env.update(overrides)
            res = subprocess.run([str(exe), str(case_id)], env=env, timeout=30, check=False)
            if res.returncode != 0:
                print(f"FAIL test-vm3d-vsync-quirk case {case_id} (rc={res.returncode})", file=sys.stderr)
                return res.returncode
            if case_id == 11:
                if not aot_file.is_file() or aot_file.stat().st_size == 0:
                    print("FAIL test-vm3d-vsync-quirk case 11 did not persist AOT cache", file=sys.stderr)
                    return 1

    print("ALL test-vm3d-vsync-quirk cases PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
