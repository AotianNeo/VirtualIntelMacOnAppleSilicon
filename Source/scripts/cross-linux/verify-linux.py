#!/usr/bin/env python3
"""Pure-Linux verification suite (L1 Mach-O/closure + L2 rcodesign/entitlements/pack + L3 native Linux ARM64 CEngine compile)."""
import argparse
import json
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys


def fail(msg: str):
    print(f"::error::{msg}", file=sys.stderr)
    sys.exit(1)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--app", type=Path, required=True)
    ap.add_argument("--dist", type=Path, required=True)
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--work", type=Path, required=True)
    args = ap.parse_args()

    app = args.app.resolve()
    rt = app / "Contents/Resources/Runtime"
    dist = args.dist.resolve()

    print("=== [L1] Mach-O Architecture, Dylib Closure & Forbidden Framework Audit ===", flush=True)
    machos = [
        app / "Contents/MacOS/ChimeraVM",
        rt / "bin/qemu-system-x86_64",
        rt / "bin/qemu-img",
        rt / "bin/qemu-nbd",
        rt / "bin/vim-deploy",
        rt / "libexec/virgl_render_server",
        rt / "libexec/swtpm",
        *sorted(p for p in (rt / "lib").glob("*.dylib") if not p.is_symlink()),
        *sorted(p for p in (rt / "aero-runtime/lib").glob("*.dylib") if not p.is_symlink()),
    ]
    bad_prefixes = ("/__w/", "/work/", "/tmp/", "/home/", "/root/", "/opt/homebrew", "/usr/local", "/Users/", "/private/")
    forbidden_qemu = (
        "AppKit.framework", "Cocoa.framework", "OpenGL.framework",
        "ApplicationServices.framework", "CoreGraphics.framework", "libSDL2",
        "libcrypto", "libssl", "libtpms", "libswtpm",
    )

    for m in machos:
        if not m.is_file():
            fail(f"Missing Mach-O binary: {m}")
        finfo = subprocess.check_output(["file", str(m)], text=True)
        if "Mach-O 64-bit arm64" not in finfo:
            fail(f"Non-arm64 Mach-O {m}: {finfo}")
        deps_out = subprocess.check_output(["llvm-objdump", "--macho", "--dylibs-used", str(m)], text=True)
        for ln in deps_out.splitlines()[1:]:
            s = ln.strip()
            if not s or s.endswith(":"):
                continue
            dep = s.split(" (compatibility", 1)[0].strip()
            if any(dep.startswith(bp) for bp in bad_prefixes):
                fail(f"Non-relocated path {dep} in {m}")
            if m.name == "qemu-system-x86_64":
                for bad in forbidden_qemu:
                    if bad in dep:
                        fail(f"Forbidden UI framework {bad} linked in qemu-system-x86_64")
            if dep.startswith("@loader_path/"):
                resolved = (m.parent / dep[len("@loader_path/"):]).resolve()
                if not resolved.is_file():
                    fail(f"Broken @loader_path ref {dep} -> {resolved} in {m}")
            elif dep.startswith("@rpath/"):
                rel = dep[len("@rpath/"):]
                if not (m.parent / rel).exists() and not (rt / "aero-runtime/lib" / rel).exists():
                    fail(f"Broken @rpath ref {dep} in {m}")
        ph = subprocess.check_output(["llvm-objdump", "--macho", "--private-headers", str(m)], text=True)
        for ln in ph.splitlines():
            if "path " in ln and any(bp in ln for bp in bad_prefixes):
                fail(f"Leaked dev LC_RPATH in {m}: {ln.strip()}")

    print(f"PASS [L1]: {len(machos)} Mach-O arm64 binaries clean (0 leaked paths, 0 broken refs, 0 forbidden frameworks).", flush=True)

    print("=== [L2] rcodesign Signature, Entitlements, Resources & Package Audit ===", flush=True)
    if not (app / "Contents/_CodeSignature/CodeResources").is_file():
        fail("Missing Contents/_CodeSignature/CodeResources")
    sig_info = subprocess.check_output(["rcodesign", "print-signature-info", str(rt / "bin/qemu-system-x86_64")], text=True)
    if "com.apple.security.hypervisor" not in sig_info:
        fail(f"Missing com.apple.security.hypervisor entitlement:\n{sig_info}")
    for req in [
        app / "Contents/Info.plist",
        app / "Contents/Resources/Base.lproj/MainMenu.nib",
        app / "Contents/Resources/Assets.car",
        app / "Contents/Resources/AppIcon.icns",
        app / "Contents/Resources/en.lproj/Localizable.strings",
        app / "Contents/Resources/zh-Hans.lproj/Localizable.strings",
        rt / "Firmware/OVMF_CODE.fd",
        rt / "Firmware/OVMF_IA32_CODE.fd",
        rt / "Firmware/OVMF_IA32_VARS.fd",
        rt / "DeploymentLicenses/wimlib.txt",
        rt / "Drivers/viogpu3d/win2022-pkg/viogpu3d.inf",
        rt / "Drivers/viogpu3d/win7-pkg/viogpu3d.inf",
        rt / "bin/qemu-nbd",
        rt / "bin/vim-deploy",
        rt / "libexec/virgl_render_server",
        rt / "libexec/swtpm",
        rt / "lib/libEGL.dylib",
        rt / "lib/libGLESv2.dylib",
        rt / "lib/libepoxy.0.dylib",
        rt / "lib/libvirglrenderer.1.dylib",
        rt / "lib/libdxmt-native.dylib",
        rt / "lib/libd3dmetal-native.dylib",
        rt / "pc-bios/bios-256k.bin",
        rt / "pc-bios/vgabios-stdvga.bin",
        rt / "pc-bios/efi-virtio.rom",
        rt / "aero-runtime/share/vulkan/icd.d/MoltenVK_icd.json",
    ]:
        if not req.is_file():
            fail(f"Missing bundle asset: {req}")
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    if info.get("CFBundleExecutable") != "ChimeraVM":
        fail(f"Unexpected CFBundleExecutable: {info.get('CFBundleExecutable')}")
    if info.get("CFBundleIdentifier") != "com.aotianneo.chimeravm":
        fail(f"Unexpected CFBundleIdentifier: {info.get('CFBundleIdentifier')}")
    expected_sha = subprocess.check_output(
        ["git", "-c", "safe.directory=*", "-C", str(args.repo.resolve()), "rev-parse", "--short=8", "HEAD"],
        text=True,
    ).strip()
    if info.get("CFBundleShortVersionString") != expected_sha:
        fail(f"Unexpected CFBundleShortVersionString: {info.get('CFBundleShortVersionString')} != {expected_sha}")
    icd = json.loads((rt / "aero-runtime/share/vulkan/icd.d/MoltenVK_icd.json").read_text())
    if icd["ICD"]["library_path"] != "../../../lib/libMoltenVK.dylib":
        fail(f"Unexpected MoltenVK ICD path: {icd}")
    subprocess.run(["unzip", "-tq", str(dist / "ChimeraVM-arm64.zip")], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=dist, check=True)
    print("PASS [L2]: CodeResources, Hypervisor entitlement, assets, zip & SHA256SUMS verified.", flush=True)

    print("=== [L3] Native Linux ARM64 CEngine DBT Translator Compilation Check ===", flush=True)
    cdir = args.repo.resolve() / "Source/HybridHypervisor/Sources/CEngine"
    tdir = args.work.resolve() / "linux-cengine-test"
    if tdir.exists():
        shutil.rmtree(tdir)
    shim = tdir / "shims"
    for d in (shim / "mach", shim / "libkern", shim / "sys"):
        d.mkdir(parents=True)
    (shim / "mach/mach_time.h").write_text(
        "#pragma once\n#include <stdint.h>\n#include <time.h>\n"
        "typedef struct { uint32_t numer; uint32_t denom; } mach_timebase_info_data_t;\n"
        "static inline int mach_timebase_info(mach_timebase_info_data_t *i) { i->numer = 1; i->denom = 1; return 0; }\n"
        "static inline uint64_t mach_absolute_time(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec; }\n"
    )
    (shim / "libkern/OSCacheControl.h").write_text(
        "#pragma once\n#include <stddef.h>\n"
        "static inline void sys_icache_invalidate(void *s, size_t n) { __builtin___clear_cache((char *)s, (char *)s + n); }\n"
    )
    (shim / "sys/sysctl.h").write_text(
        "#pragma once\n#include <stddef.h>\n"
        "static inline int sysctlbyname(const char *n, void *o, size_t *ol, void *np, size_t nl) { (void)n;(void)o;(void)ol;(void)np;(void)nl; return -1; }\n"
    )
    # halt.c is Apple-only kqueue + AudioToolbox/AudioWorkInterval scheduling (verified via Darwin cross-compile in Stage 1).
    c_srcs = sorted(p for p in cdir.rglob("*.c") if p.name not in ("monitor_blob.c", "halt.c"))
    for src in c_srcs:
        subprocess.run([
            "clang", "-O2", "-march=armv8.5-a+crc",
            "-DKERN_SUCCESS=0", "-DQOS_CLASS_UTILITY=0", "-DQOS_CLASS_USER_INITIATED=0",
            "-Dpthread_set_qos_class_self_np(a,b)=0",
            "-Dpthread_cond_timedwait_relative_np(c,m,t)=pthread_cond_timedwait(c,m,t)",
            f"-I{shim}", f"-I{cdir / 'include'}", f"-I{cdir / 'third_party/zydis'}", f"-I{cdir / 'third_party/box64'}",
            "-c", str(src), "-o", str(tdir / f"{src.name}.o"),
        ], check=True)
    print(f"PASS [L3]: All {len(c_srcs)}/{len(c_srcs)} CEngine DBT C files compiled natively on Linux ARM64.", flush=True)


if __name__ == "__main__":
    main()
