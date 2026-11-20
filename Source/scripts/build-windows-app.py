#!/usr/bin/env python3
"""Build a self-contained arm64 macOS app bundle for Windows Vista / 7 VMs.

Builds/reuses:
  1. Windows-optimized HybridHypervisor (libEngine.a)
  2. arm64 QEMU 11.1.50 (--disable-pvg, -Dhvdbt_engine, Hypervisor entitlement)
  3. Virtual Intel Mac.xcodeproj (arm64)
  4. Packages Runtime/bin/{qemu-system-x86_64,qemu-img} and Runtime/pc-bios
"""
import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path


def run(cmd, cwd=None, env=None):
    print("+", " ".join(str(c) for c in cmd), flush=True)
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--configuration", choices=["Debug", "Release"], default="Debug")
    parser.add_argument("--rebuild-engine", action="store_true")
    parser.add_argument("--rebuild-qemu", action="store_true")
    parser.add_argument("--output", type=Path, help="Output .app bundle path")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 8)
    args = parser.parse_args()

    source = Path(__file__).resolve().parents[1]
    build_root = source / "Build"
    engine_out = build_root / "HybridEngine"
    engine_pkg = engine_out / "Package"
    qemu_src = source / "vendor/qemu"
    qemu_build = build_root / "QEMU-arm64"
    app_derived = build_root / "App"
    output_app = args.output or (build_root / "Products" / "Virtual Aero Glass.app")

    # 1. HybridHypervisor
    if args.rebuild_engine or not (engine_pkg / ".build/release/libEngine.a").is_file():
        run(["zsh", str(source / "scripts/build-hybrid-engine"), str(engine_out), "--library-only"])

    # 2. arm64 QEMU with HybridHypervisor (--disable-pvg)
    qemu_build.mkdir(parents=True, exist_ok=True)
    if args.rebuild_qemu or not (qemu_build / "build.ninja").is_file():
        run([
            str(qemu_src / "configure"),
            "--target-list=x86_64-softmmu",
            "--without-default-features",
            "--enable-tcg",
            "--disable-hvf",
            "--disable-pvg",
            "--enable-pixman",
            "--enable-slirp",
            "--enable-sdl",
            "--enable-coreaudio",
            "--enable-libusb",
            "--enable-tools",
            "--enable-hmp",
            "--disable-docs",
            "--disable-guest-agent",
            "--disable-werror",
            "--disable-rust",
            "--disable-plugins",
            f"--python={sys.executable}",
            f"-Dhvdbt_engine={engine_pkg}",
        ], cwd=qemu_build)

    if args.rebuild_qemu or not (qemu_build / "qemu-system-x86_64").is_file() or not (qemu_build / "qemu-img").is_file():
        run(["ninja", f"-j{args.jobs}", "qemu-system-x86_64", "qemu-img"], cwd=qemu_build)

    # 3. Xcode App
    run([
        "xcodebuild",
        "-project", str(source / "VirtualIntelMac.xcodeproj"),
        "-scheme", "Virtual Intel Mac",
        "-configuration", args.configuration,
        "-derivedDataPath", str(app_derived),
        "CODE_SIGNING_ALLOWED=NO",
        "ARCHS=arm64",
        "ONLY_ACTIVE_ARCH=YES",
        "-quiet",
        "build",
    ])

    built_app = app_derived / "Build/Products" / args.configuration / "Virtual Aero Glass.app"
    if not built_app.is_dir():
        sys.exit(f"Built app not found at {built_app}")

    # 4. Assemble self-contained bundle
    output_app.parent.mkdir(parents=True, exist_ok=True)
    if output_app.exists():
        shutil.rmtree(output_app)
    shutil.copytree(built_app, output_app, symlinks=True)

    runtime_dir = output_app / "Contents/Resources/Runtime"
    bin_dir = runtime_dir / "bin"
    bios_dir = runtime_dir / "pc-bios"
    bin_dir.mkdir(parents=True, exist_ok=True)
    bios_dir.mkdir(parents=True, exist_ok=True)

    for tool in ("qemu-system-x86_64", "qemu-img"):
        dst = bin_dir / tool
        shutil.copy2(qemu_build / tool, dst)
        dst.chmod(0o755)

    bios_src = qemu_src / "pc-bios"
    patterns = ("*.rom", "bios*.bin", "vgabios*.bin", "kvmvapic.bin", "linuxboot*.bin", "multiboot*.bin", "pvh.bin")
    for pattern in patterns:
        for f in bios_src.glob(pattern):
            if f.is_file():
                shutil.copy2(f, bios_dir / f.name)

    # 5. Clear xattrs & codesign nested binaries with Hypervisor entitlement
    run(["xattr", "-cr", str(output_app)])
    run([
        "codesign", "--force", "--sign", "-",
        "--entitlements", str(qemu_src / "accel/hvf/entitlements.plist"),
        str(bin_dir / "qemu-system-x86_64"),
    ])
    run(["codesign", "--force", "--sign", "-", str(bin_dir / "qemu-img")])
    run(["codesign", "--force", "--sign", "-", str(output_app)])
    print(f"\nBuilt self-contained Windows VM app:\n  {output_app}", flush=True)


if __name__ == "__main__":
    main()
