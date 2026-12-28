#!/usr/bin/env python3
"""Build a self-contained arm64 macOS app bundle for Windows Vista / 7 VMs.

Builds/reuses:
  1. Windows-optimized HybridHypervisor (libEngine.a)
  2. arm64 QEMU 11.1.50 (--disable-pvg, -Dhvdbt_engine, Hypervisor entitlement)
  3. ChimeraVM (arm64)
  4. Packages Runtime/bin/{qemu-system-x86_64,qemu-img}, relocated Runtime/lib,
     and Runtime/pc-bios
"""
import argparse
from collections import deque
import importlib.util
import os
import plistlib
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_signing

APP_IDENTIFIER = "com.aotianneo.chimeravm"


def _load_packager():
    path = Path(__file__).resolve().parent / "package-vag-runtime.py"
    spec = importlib.util.spec_from_file_location("package_vag_runtime", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _strip_inherited_usb_helper(app: Path) -> None:
    """Clean Xcode output when using ChimeraVM's older runtime packager."""
    labels = ("com.mac.virtualintelmac.usb-helper", "com.hongyus.virtualaeroglass.usb-helper")
    contents = app / "Contents"
    for label in labels:
        helper = contents / "Library/LaunchServices" / label
        if helper.is_symlink() or helper.is_file():
            helper.unlink()
        elif helper.is_dir():
            shutil.rmtree(helper)

    for path, key in ((contents / "Info.plist", "VIMUSBHelperSourceHash"),
                      (contents / "Resources/Runtime/Packaging.plist", "USBHelper")):
        if not path.is_file():
            continue
        data = path.read_bytes()
        info = plistlib.loads(data)
        original = info.copy()
        info.pop(key, None)
        if path.name == "Info.plist" and "SMPrivilegedExecutables" in info:
            services = {k: v for k, v in info["SMPrivilegedExecutables"].items() if k not in labels}
            if services:
                info["SMPrivilegedExecutables"] = services
            else:
                del info["SMPrivilegedExecutables"]
        if original != info:
            fmt = plistlib.FMT_BINARY if data.startswith(b"bplist") else plistlib.FMT_XML
            path.write_bytes(plistlib.dumps(info, fmt=fmt))


def _smoke_check_runtime(app: Path) -> None:
    """Check the final binaries even when package-vag-runtime predates USB support."""
    import build_usb_deps

    bin_dir = app / "Contents/Resources/Runtime/bin"
    qemu = bin_dir / "qemu-system-x86_64"
    build_usb_deps.verify_qemu_linkage(qemu, bundle=app)
    clean = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": os.environ.get("HOME", "/tmp")}
    for tool in (qemu, bin_dir / "qemu-img"):
        run([str(tool), "--version"], env=clean)
    result = subprocess.run([str(qemu), "-device", "usb-redir,help"], env=clean,
                            capture_output=True, text=True, check=True)
    if "chardev" not in result.stdout + result.stderr:
        raise RuntimeError("Packaged QEMU lacks usb-redir support")


def _ninja_has_usb_redir(build_ninja: Path, usb_deps_root: Path) -> bool:
    if not build_ninja.is_file():
        return False
    ninja_text = build_ninja.read_text(encoding="utf-8", errors="ignore")
    if "hw/usb/redirect.c" not in ninja_text:
        return False
    expected = {
        name: (usb_deps_root / "arm64/lib" / name).resolve()
        for name in ("libusbredirparser.a", "libusb-1.0.a")
    }
    found: set[str] = set()
    # Meson often writes normalized-later relative segments like lib/pkgconfig/../../lib/libusb-1.0.a.
    pattern = re.compile(r"(?:[^\s'\"=]|(?:\$ ))+(?:libusbredirparser\.a|libusb-1\.0\.a)")
    for raw in pattern.findall(ninja_text):
        token = raw.replace("$:", ":").replace("$ ", " ").lstrip("-L")
        name = Path(token).name
        if name not in expected:
            continue
        candidate = Path(token)
        if not candidate.is_absolute():
            candidate = build_ninja.parent / candidate
        normalized = Path(os.path.normpath(str(candidate)))
        try:
            resolved = normalized.resolve()
        except OSError:
            resolved = normalized
        if resolved == expected[name] or normalized == Path(os.path.normpath(str(expected[name]))):
            found.add(name)
    return found == set(expected)


def run(cmd, cwd=None, env=None):
    print("+", " ".join(str(c) for c in cmd), flush=True)
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def detect_brew_prefix() -> Path:
    brew = shutil.which("brew")
    if brew:
        try:
            out = subprocess.check_output([brew, "--prefix"], text=True).strip()
            if out:
                return Path(out)
        except (OSError, subprocess.CalledProcessError):
            pass
    for cand in (Path("/opt/homebrew"), Path("/usr/local")):
        if cand.is_dir():
            return cand
    return Path("/opt/homebrew")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--configuration", choices=["Debug", "Release"], default="Debug")
    parser.add_argument("--signing-identity", default=os.environ.get("VIM_CODESIGN_IDENTITY", "-"),
                        help='Codesigning identity ("-", "local" for persistent self-signed dev cert, or cert name/SHA-1)')
    parser.add_argument("--usb-helper", choices=["auto", "require", "skip"], default="auto",
                        help="Embed SMJobBless USBHelper (auto: embed when --signing-identity is persistent)")
    parser.add_argument("--rebuild-engine", action="store_true")
    parser.add_argument("--rebuild-usb-deps", action="store_true")
    parser.add_argument("--rebuild-qemu", action="store_true")
    parser.add_argument("--output", type=Path, help="Output .app bundle path")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 8)
    args = parser.parse_args()

    # Show --help even when the local checkout lacks the USB build tools.
    # USB redirection remains mandatory for QEMU, even with --usb-helper skip.
    import build_usb_deps

    source = Path(__file__).resolve().parents[1]
    packager = _load_packager()
    cert_info = build_signing.resolve_certificate(source, args.signing_identity)
    signing_identity = cert_info.fingerprint
    embed_usb_helper = build_signing.should_embed_usb_helper(signing_identity, args.usb_helper)

    build_root = source / "Build"
    brew_prefix = detect_brew_prefix()
    engine_out = build_root / "HybridEngine"
    engine_pkg = engine_out / "Package"
    usb_deps_root = build_root / "USBDeps-arm64"
    qemu_src = source / "vendor/qemu"
    qemu_build = build_root / "QEMU-arm64"
    gpu_prefix = build_root / "GPU-arm64"
    angle_inc = build_root / "GPU-src/WebKit/Source/ThirdParty/ANGLE/include"
    angle_lib = gpu_prefix / "ANGLE.xcarchive/Products/usr/local/lib"
    has_gpu_stack = (gpu_prefix / "lib/libvirglrenderer.1.dylib").is_file() and (gpu_prefix / "libexec/virgl_render_server").is_file()
    app_derived = build_root / "App"
    output_app = args.output or (build_root / "Products" / "ChimeraVM.app")

    # 1. HybridHypervisor
    if args.rebuild_engine or not (engine_pkg / ".build/release/libEngine.a").is_file():
        run(["zsh", str(source / "scripts/build-hybrid-engine"), str(engine_out), "--library-only"])

    # 1.5. Static patched libusb-1.0 + libusbredir{parser,host}
    usb_deps_root = build_usb_deps.build_usb_deps(
        source, usb_deps_root, jobs=args.jobs, force_rebuild=args.rebuild_usb_deps
    )
    usb_pc_dir = usb_deps_root / "arm64/lib/pkgconfig"

    # 2. arm64 QEMU with HybridHypervisor (--disable-pvg, --enable-libusb, --enable-usb-redir)
    qemu_build.mkdir(parents=True, exist_ok=True)
    build_ninja = qemu_build / "build.ninja"
    has_usb_redir_configured = _ninja_has_usb_redir(build_ninja, usb_deps_root)
    needs_qemu_configure = args.rebuild_qemu or not build_ninja.is_file() or not has_usb_redir_configured
    if needs_qemu_configure:
        qemu_cfg = [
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
            "--enable-usb-redir",
            "--enable-tools",
            "--enable-hmp",
            "--disable-docs",
            "--disable-guest-agent",
            "--disable-werror",
            "--disable-rust",
            "--disable-plugins",
            f"--python={sys.executable}",
            f"-Dhvdbt_engine={engine_pkg}",
        ]
        cfg_env = os.environ.copy()
        pkg_config_paths = [str(usb_pc_dir)]
        if has_gpu_stack:
            qemu_cfg.extend([
                "--enable-cocoa",
                "--enable-opengl",
                "--enable-virglrenderer",
                f"--extra-cflags=-I{angle_inc}",
                f"--extra-ldflags=-L{angle_lib} -Wl,-rpath,@executable_path/../lib",
            ])
            pkg_config_paths.append(str(gpu_prefix / "lib/pkgconfig"))
        pkg_config_paths.append(str(brew_prefix / "lib/pkgconfig"))
        if cfg_env.get("PKG_CONFIG_PATH"):
            pkg_config_paths.append(cfg_env["PKG_CONFIG_PATH"])
        cfg_env["PKG_CONFIG_PATH"] = ":".join(pkg_config_paths)
        run(qemu_cfg, cwd=qemu_build, env=cfg_env)

    # A changed static archive must trigger an incremental relink even if both tools exist.
    run(["ninja", f"-j{args.jobs}", "qemu-system-x86_64", "qemu-img"], cwd=qemu_build)

    build_usb_deps.verify_qemu_linkage(
        qemu_build / "qemu-system-x86_64",
        (gpu_prefix / "lib", angle_lib, brew_prefix / "lib"),
    )

    # 3. Xcode App
    project = source / "ChimeraVM.xcodeproj"
    if not (project / "project.pbxproj").is_file():
        project = source / "VirtualIntelMac.xcodeproj"
    run([
        "xcodebuild",
        "-project", str(project),
        "-scheme", "ChimeraVM",
        "-configuration", args.configuration,
        "-derivedDataPath", str(app_derived),
        "CODE_SIGNING_ALLOWED=NO",
        "ARCHS=arm64",
        "ONLY_ACTIVE_ARCH=YES",
        "-quiet",
        "build",
    ])

    built_app = app_derived / "Build/Products" / args.configuration / "ChimeraVM.app"
    if not built_app.is_dir():
        sys.exit(f"Built app not found at {built_app}")

    # 4. Assemble self-contained bundle with complete dependency relocation
    output_app.parent.mkdir(parents=True, exist_ok=True)
    if output_app.exists():
        shutil.rmtree(output_app)
    shutil.copytree(built_app, output_app, symlinks=True)
    getattr(packager, "strip_inherited_usb_helper", _strip_inherited_usb_helper)(output_app)

    runtime_dir = output_app / "Contents/Resources/Runtime"
    bin_dir = runtime_dir / "bin"
    lib_dir = runtime_dir / "lib"
    libexec_dir = runtime_dir / "libexec"
    bios_dir = runtime_dir / "pc-bios"
    for d in (bin_dir, lib_dir, libexec_dir, bios_dir):
        d.mkdir(parents=True, exist_ok=True)

    for tool in ("qemu-system-x86_64", "qemu-img"):
        dst = bin_dir / tool
        shutil.copy2(qemu_build / tool, dst)
        dst.chmod(0o755)

    copied_libs: dict[str, Path] = {}
    queue: deque[Path] = deque()
    relocate_bins = [bin_dir / "qemu-system-x86_64", bin_dir / "qemu-img"]
    bundled_server = None
    bundled_swtpm = None

    if has_gpu_stack:
        # Bundle MIT-licensed host backends only; never bundle Apple's proprietary D3DMetal.framework.
        gpu_libs = [
            gpu_prefix / "lib/libvirglrenderer.1.dylib",
            gpu_prefix / "lib/libdxmt-native.dylib",
            gpu_prefix / "lib/libd3dmetal-native.dylib",
            gpu_prefix / "lib/libepoxy.0.dylib",
            angle_lib / "libEGL.dylib",
            angle_lib / "libGLESv2.dylib",
        ]
        for src_lib in gpu_libs:
            if src_lib.is_file():
                dst_lib = lib_dir / src_lib.name
                shutil.copy2(src_lib.resolve(), dst_lib)
                dst_lib.chmod(0o755)
                copied_libs[src_lib.name] = dst_lib
                queue.append(dst_lib)
        bundled_server = libexec_dir / "virgl_render_server"
        shutil.copy2(gpu_prefix / "libexec/virgl_render_server", bundled_server)
        bundled_server.chmod(0o755)
        relocate_bins.append(bundled_server)

    swtpm_src = gpu_prefix / "libexec/swtpm"
    if swtpm_src.is_file():
        bundled_swtpm = libexec_dir / "swtpm"
        shutil.copy2(swtpm_src, bundled_swtpm)
        bundled_swtpm.chmod(0o755)
        relocate_bins.append(bundled_swtpm)

    # Relocate all non-system dependencies (including Homebrew GLib/Pixman/SLIRP/SDL2/SDL3)
    # so Hardened Runtime library validation succeeds under Apple signing identities.
    search_dirs = [gpu_prefix / "lib", angle_lib]
    for bin_path in relocate_bins:
        packager.relocate_macho(bin_path, lib_dir, False, search_dirs, copied_libs, queue)
    while queue:
        packager.relocate_macho(queue.popleft(), lib_dir, True, search_dirs, copied_libs, queue)
    packager.bundle_sdl3_if_needed(lib_dir, copied_libs, queue, search_dirs)
    while queue:
        packager.relocate_macho(queue.popleft(), lib_dir, True, search_dirs, copied_libs, queue)

    for link_name, target_name in (("libvirglrenderer.dylib", "libvirglrenderer.1.dylib"),
                                   ("libepoxy.dylib", "libepoxy.0.dylib")):
        link = lib_dir / link_name
        if not link.exists() and (lib_dir / target_name).exists():
            link.symlink_to(target_name)

    bios_src = qemu_src / "pc-bios"
    patterns = ("*.rom", "bios*.bin", "vgabios*.bin", "kvmvapic.bin", "linuxboot*.bin", "multiboot*.bin", "pvh.bin")
    for pattern in patterns:
        for f in bios_src.glob(pattern):
            if f.is_file():
                shutil.copy2(f, bios_dir / f.name)

    # Verify zero external /opt/homebrew or checkout references before signing.
    packager.verify_portability(output_app)

    # 5. Clear xattrs & codesign inside-out with Hypervisor entitlement
    run(["xattr", "-cr", str(output_app)])
    sign_args = build_signing.codesign_flags(cert_info)
    for dylib in sorted(lib_dir.glob("*.dylib")):
        if not dylib.is_symlink():
            run(sign_args + [str(dylib)])
    if bundled_server:
        run(sign_args + ["--identifier", f"{APP_IDENTIFIER}.virgl-render-server", str(bundled_server)])
    if bundled_swtpm:
        run(sign_args + ["--identifier", f"{APP_IDENTIFIER}.swtpm", str(bundled_swtpm)])
    with tempfile.TemporaryDirectory(prefix="chimera-qemu-sign-") as temp:
        qemu_entitlements = source / "support/QEMU.entitlements"
        if not qemu_entitlements.is_file():
            # ChimeraVM's HVF plist grants Hypervisor alone. The signed TCG
            # runtime also needs JIT under the hardened runtime.
            qemu_entitlements = Path(temp) / "QEMU.entitlements"
            qemu_entitlements.write_bytes(plistlib.dumps({
                "com.apple.security.hypervisor": True,
                "com.apple.security.cs.allow-jit": True,
            }))
        run(sign_args + ["--identifier", f"{APP_IDENTIFIER}.qemu",
                         "--entitlements", str(qemu_entitlements), str(bin_dir / "qemu-system-x86_64")])
    run(sign_args + ["--identifier", f"{APP_IDENTIFIER}.qemu-img", str(bin_dir / "qemu-img")])
    if embed_usb_helper:
        if not build_usb_deps.usb_deps_outputs_ready(usb_deps_root, source):
            build_usb_deps.build_usb_deps(source, usb_deps_root, jobs=args.jobs)
        usb_helper_receipt = runpy.run_path(str(source / "scripts/build-usb-helper.py"))["build"](
            source,
            output_app,
            signing_identity,
            dependencies=usb_deps_root,
            kind="usb",
            archs=("arm64",),
            check_freshness=False,
        )
        print(f"Embedded privileged USB helper: {usb_helper_receipt}", flush=True)
        packager.verify_portability(output_app)
    build_usb_deps.stage_usb_licenses(source, output_app, usb_deps_root)

    app_entitlements = source / "support/App.entitlements"
    app_sign = list(sign_args)
    if app_entitlements.is_file():
        app_sign += ["--entitlements", str(app_entitlements)]
    run(app_sign + [str(output_app)])
    run(["codesign", "--verify", "--deep", "--strict", str(output_app)])
    getattr(packager, "smoke_check_runtime", _smoke_check_runtime)(output_app)
    print(f"\nBuilt self-contained Windows VM app:\n  {output_app}", flush=True)


if __name__ == "__main__":
    main()
