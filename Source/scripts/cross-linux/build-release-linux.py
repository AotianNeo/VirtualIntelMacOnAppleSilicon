#!/usr/bin/env python3
"""End-to-end pure-Linux (Ubuntu 26.04 ARM64) cross-build orchestrator for ChimeraVM.app.

Zero Xcode, zero macOS runner, zero 680 MiB CLTools_Executables.pkg:
- Targets arm64-apple-macosx13.0 (native Swift 5.6/Concurrency in macOS dyld shared cache; no libswiftCompatibility*.a needed)
- Uses a tiny open-source os_version_check.c shim for __isPlatformVersionAtLeast (no libclang_rt.osx.a needed)
- Cross-compiles HybridEngine (Swift + CEngine), aero-runtime (DXVK + WSI + Homebrew MoltenVK/Vulkan),
  QEMU (qemu-system-x86_64 + qemu-img), and AppKit (44 .m + 3 .c + .xcstrings)
- Relocates all dylibs via llvm-install-name-tool, signs bottom-up via rcodesign with Hypervisor entitlement,
  and packages .zip + clean RockRidge .dmg + SHA256SUMS.
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import struct
import subprocess
import sys

DEPLOY_TARGET = "13.0"
TARGET_TRIPLE = f"arm64-apple-macosx{DEPLOY_TARGET}"
DXVK_COMMIT = "40e01640396d03f9fddeb697f5ee00ae893ecb75"
DXBC_SPIRV_COMMIT = "bf14419e5fa7eacb817b7b632f03cb61d61bbad7"

OS_VERSION_CHECK_C = r"""
/* Minimal Apache-2.0 compatible __isPlatformVersionAtLeast for Darwin arm64 cross-builds. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>

static int cached_major = 0, cached_minor = 0, cached_sub = 0;

static void init_os_version(void) {
    if (cached_major > 0) return;
    char buf[64] = {0};
    size_t sz = sizeof(buf) - 1;
    if (sysctlbyname("kern.osproductversion", buf, &sz, NULL, 0) == 0) {
        int maj = 0, min = 0, sub = 0;
        if (sscanf(buf, "%d.%d.%d", &maj, &min, &sub) >= 1) {
            cached_major = maj;
            cached_minor = min;
            cached_sub = sub;
            return;
        }
    }
    cached_major = 15;
}

int32_t __isPlatformVersionAtLeast(uint32_t platform, uint32_t major, uint32_t minor, uint32_t subminor) {
    (void)platform;
    init_os_version();
    if ((uint32_t)cached_major != major) return (uint32_t)cached_major > major;
    if ((uint32_t)cached_minor != minor) return (uint32_t)cached_minor > minor;
    return (uint32_t)cached_sub >= subminor;
}
"""


def run(cmd, *, cwd=None, env=None, capture=False):
    s = [str(c) for c in cmd]
    if capture:
        return subprocess.check_output(s, cwd=cwd, env=env, text=True).strip()
    print("+", " ".join(s[:14]), ("..." if len(s) > 14 else ""), flush=True)
    subprocess.run(s, cwd=cwd, env=env, check=True)
    return ""


def macho_deps(path: Path):
    out = subprocess.check_output(
        ["llvm-objdump", "--macho", "--dylibs-used", str(path)], text=True, stderr=subprocess.DEVNULL
    )
    deps = []
    for ln in out.splitlines()[1:]:
        s = ln.strip()
        if s and not s.endswith(":"):
            dep = s.split(" (compatibility", 1)[0].strip()
            if dep and dep not in deps:
                deps.append(dep)
    return deps


def macho_id(path: Path):
    out = subprocess.check_output(
        ["llvm-objdump", "--macho", "--dylib-id", str(path)], text=True, stderr=subprocess.DEVNULL
    )
    for ln in out.splitlines()[1:]:
        s = ln.strip()
        if s and not s.endswith(":"):
            return s.split(" (compatibility", 1)[0].strip()
    return None


def macho_rpaths(path: Path):
    out = subprocess.check_output(
        ["llvm-objdump", "--macho", "--private-headers", str(path)], text=True, stderr=subprocess.DEVNULL
    )
    lines = out.splitlines()
    rpaths = []
    for i, ln in enumerate(lines):
        if "cmd LC_RPATH" in ln and i + 2 < len(lines):
            p = lines[i + 2].strip()
            if p.startswith("path "):
                rp = p.split("path ", 1)[1].split(" (offset", 1)[0]
                if rp not in rpaths:
                    rpaths.append(rp)
    return rpaths


def is_dev_rpath(rp: str, work_prefix: str) -> bool:
    if rp.startswith(("@loader_path", "@executable_path", "@rpath", "/System/", "/usr/lib/")):
        return False
    return (
        rp.startswith((work_prefix, "/__w/", "/work/", "/tmp/", "/home/", "/root/", "/opt/homebrew", "/usr/local", "/Users/", "/private/"))
        or "Cellar" in rp
        or rp.startswith("/")
    )


def strip_dev_rpaths(binary: Path, work_prefix: str):
    for rp in macho_rpaths(binary):
        if is_dev_rpath(rp, work_prefix):
            subprocess.run(["llvm-install-name-tool", "-delete_rpath", rp, str(binary)], check=True)


def setup_toolchain(work: Path, sdk: Path, brew: Path):
    bin_dir = work / "cross-bin"
    res_dir = work / "swift-darwin-res"
    rt_dir = work / "darwin-stubs"
    for d in (bin_dir, res_dir / "bin", res_dir / "lib/swift/macosx", rt_dir):
        d.mkdir(parents=True, exist_ok=True)

    # 1. Clean Darwin-only Swift resource-dir (no Linux os/dispatch/CoreFoundation header shadowing!)
    for name, target in [
        ("clang", Path("/usr/lib/swift/clang")),
        ("shims", sdk / "usr/lib/swift/shims"),
        ("host", Path("/usr/lib/swift/host")),
    ]:
        lp = res_dir / name
        if lp.exists() or lp.is_symlink():
            lp.unlink()
        os.symlink(target, lp)

    # 2. Empty stub archives for QEMU meson.build (-lswiftCompatibility56 -lswiftCompatibilityConcurrency)
    #    Safe because we target macOS 13.0 where Swift 5.6 + Concurrency live natively in /usr/lib/swift.
    empty_c = rt_dir / "empty_stub.c"
    empty_o = rt_dir / "empty_stub.o"
    empty_c.write_text("int _vim_swift_compat_noop(void) { return 0; }\n")
    run([
        "/usr/bin/clang", "-target", TARGET_TRIPLE, "-isysroot", str(sdk),
        "-O2", "-c", str(empty_c), "-o", str(empty_o),
    ])
    for lib_name in ("libswiftCompatibility56.a", "libswiftCompatibilityConcurrency.a"):
        stub_a = res_dir / "lib/swift/macosx" / lib_name
        if stub_a.exists():
            stub_a.unlink()
        run(["llvm-ar", "rcs", str(stub_a), str(empty_o)])

    # 3. Minimal Apache-2.0 os_version_check.a providing __isPlatformVersionAtLeast (no libclang_rt.osx.a needed!)
    ovc_c = rt_dir / "os_version_check.c"
    ovc_o = rt_dir / "os_version_check.o"
    ovc_a = rt_dir / "libos_version_check.a"
    ovc_c.write_text(OS_VERSION_CHECK_C)
    run([
        "/usr/bin/clang", "-target", TARGET_TRIPLE, "-isysroot", str(sdk),
        "-O2", "-c", str(ovc_c), "-o", str(ovc_o),
    ])
    if ovc_a.exists():
        ovc_a.unlink()
    run(["llvm-ar", "rcs", str(ovc_a), str(ovc_o)])

    # 4. Darwin arm64 clang/clang++/pkg-config/xcrun/codesign wrappers
    def write_cc_wrapper(name: str, real_cc: str):
        p = bin_dir / name
        p.write_text(f"""#!/usr/bin/env bash
is_compile_only=0
args=()
for a in "$@"; do
  case "$a" in
    -c|-S|-E|-M|-MM) is_compile_only=1 ;;
  esac
  if [ "$a" = "-L/usr/lib/swift" ]; then
    args+=("-L{sdk}/usr/lib/swift")
  else
    args+=("$a")
  fi
done
if [ "$is_compile_only" -eq 1 ]; then
  if [ -n "${{CCACHE_DIR:-}}" ] && command -v ccache >/dev/null 2>&1; then
    exec ccache {real_cc} -target {TARGET_TRIPLE} -isysroot "{sdk}" "${{args[@]}}"
  fi
  exec {real_cc} -target {TARGET_TRIPLE} -isysroot "{sdk}" "${{args[@]}}"
else
  exec {real_cc} -target {TARGET_TRIPLE} -isysroot "{sdk}" -fuse-ld=lld "${{args[@]}}" "{ovc_a}"
fi
""")
        p.chmod(0o755)

    write_cc_wrapper("darwin-clang", "/usr/bin/clang")
    write_cc_wrapper("darwin-clang++", "/usr/bin/clang++")

    sdk_pc = work / "sdk-pkgconfig"
    sdk_pc.mkdir(parents=True, exist_ok=True)
    sdk_shims = {
        "libffi.pc": (
            f"prefix={sdk}/usr\n"
            "Name: libffi\n"
            "Description: Library supporting Foreign Function Interfaces (macOS SDK)\n"
            "Version: 3.4-rc1\n"
            "Libs: -lffi\n"
            f"Cflags: -I{sdk}/usr/include/ffi\n"
        ),
        "zlib.pc": (
            f"prefix={sdk}/usr\n"
            "Name: zlib\n"
            "Description: zlib compression library (macOS SDK)\n"
            "Version: 1.2.12\n"
            "Libs: -lz\n"
            "Cflags:\n"
        ),
        "bzip2.pc": (
            f"prefix={sdk}/usr\n"
            "Name: bzip2\n"
            "Description: bzip2 compression library (macOS SDK)\n"
            "Version: 1.0.8\n"
            "Libs: -lbz2\n"
            "Cflags:\n"
        ),
        "expat.pc": (
            f"prefix={sdk}/usr\n"
            "Name: expat\n"
            "Description: expat XML parser (macOS SDK)\n"
            "Version: 2.6.0\n"
            "Libs: -lexpat\n"
            "Cflags:\n"
        ),
        "libxml-2.0.pc": (
            f"prefix={sdk}/usr\n"
            "Name: libXML\n"
            "Description: libXML library (macOS SDK)\n"
            "Version: 2.9.13\n"
            "Libs: -lxml2\n"
            f"Cflags: -I{sdk}/usr/include/libxml2\n"
        ),
        "sqlite3.pc": (
            f"prefix={sdk}/usr\n"
            "Name: SQLite\n"
            "Description: SQL database engine (macOS SDK)\n"
            "Version: 3.43.2\n"
            "Libs: -lsqlite3\n"
            "Cflags:\n"
        ),
        "libcurl.pc": (
            f"prefix={sdk}/usr\n"
            "Name: libcurl\n"
            "Description: Library to transfer files with ftp, http, etc. (macOS SDK)\n"
            "Version: 8.7.1\n"
            "Libs: -lcurl\n"
            "Cflags:\n"
        ),
        "ncurses.pc": (
            f"prefix={sdk}/usr\n"
            "Name: ncurses\n"
            "Description: ncurses library (macOS SDK)\n"
            "Version: 5.7\n"
            "Libs: -lncurses\n"
            "Cflags:\n"
        ),
        "libedit.pc": (
            f"prefix={sdk}/usr\n"
            "Name: libedit\n"
            "Description: command line editor library (macOS SDK)\n"
            "Version: 3.0\n"
            "Libs: -ledit\n"
            "Cflags:\n"
        ),
        "uuid.pc": (
            f"prefix={sdk}/usr\n"
            "Name: uuid\n"
            "Description: Universally unique id library (macOS SDK)\n"
            "Version: 1.0.0\n"
            "Libs:\n"
            "Cflags:\n"
        ),
    }
    for pc_name, pc_body in sdk_shims.items():
        (sdk_pc / pc_name).write_text(pc_body, encoding="utf-8")

    pkgcfg = bin_dir / "darwin-pkg-config"
    pkgcfg.write_text(f"""#!/usr/bin/env bash
export PKG_CONFIG_LIBDIR="{brew}/lib/pkgconfig:{brew}/share/pkgconfig:{sdk_pc}"
export PKG_CONFIG_PATH="{brew}/lib/pkgconfig:{brew}/share/pkgconfig:{sdk_pc}"
exec /usr/bin/pkg-config "$@"
""")
    pkgcfg.chmod(0o755)

    for wname, real_bin in [
        ("darwin-ar", "/usr/bin/llvm-ar"),
        ("darwin-ranlib", "/usr/bin/llvm-ranlib"),
        ("darwin-strip", "/usr/bin/llvm-strip"),
    ]:
        p = bin_dir / wname
        p.write_text(f'#!/usr/bin/env bash\nexec {real_bin} "$@"\n')
        p.chmod(0o755)

    ln_swiftc = res_dir / "bin/swiftc"
    if ln_swiftc.exists() or ln_swiftc.is_symlink():
        ln_swiftc.unlink()
    os.symlink("/usr/bin/swiftc", ln_swiftc)

    xcrun = bin_dir / "xcrun"
    xcrun.write_text(f"""#!/usr/bin/env bash
set -euo pipefail
if [ "${{1:-}}" = "--find" ]; then
  if [ "${{2:-}}" = "swiftc" ]; then
    echo "{res_dir}/bin/swiftc"
    exit 0
  fi
  which "$2"
  exit $?
fi
if [ "${{1:-}}" = "--show-sdk-path" ]; then
  echo "{sdk}"
  exit 0
fi
if [ "${{1:-}}" = "--sdk" ] || [ "${{1:-}}" = "-sdk" ]; then
  shift 2
fi
tool="${{1:-}}"
if [ "$tool" = "metal" ] || [ "$tool" = "metallib" ]; then
  shift
  exec python3 - "$tool" "$@" <<'PY'
import hashlib, json, os, shutil, sys
from pathlib import Path

tool = sys.argv[1]
args = sys.argv[2:]
shader_dir = Path(os.environ.get("VIM_DXMT_PREBUILT_SHADERS", ""))
if not shader_dir.is_dir():
    sys.exit(f"xcrun {{tool}} shim: VIM_DXMT_PREBUILT_SHADERS not set or missing: {{shader_dir}}")
manifest = json.loads((shader_dir / "manifest.json").read_text(encoding="utf-8"))

out_path = None
in_path = None
i = 0
while i < len(args):
    a = args[i]
    if a == "-o" and i + 1 < len(args):
        out_path = Path(args[i + 1])
        i += 2
    elif a == "-c" and i + 1 < len(args):
        in_path = Path(args[i + 1])
        i += 2
    elif a.startswith("-"):
        i += 1
    else:
        in_path = Path(a)
        i += 1

if not out_path or not in_path or not in_path.is_file():
    sys.exit(f"xcrun {{tool}} shim: unable to parse input/output from args={{args!r}}")

sha = hashlib.sha256(in_path.read_bytes()).hexdigest()
if tool == "metal":
    entry = manifest.get("metal_files", {{}}).get(sha)
    if not entry:
        sys.exit(f"xcrun metal shim: no prebuilt AIR for {{in_path}} (sha256={{sha}}). Regenerate Source/prebuilt/dxmt-shaders/.")
    src_art = shader_dir / entry["air"]
else:
    entry = manifest.get("air_to_metallib", {{}}).get(sha)
    if not entry:
        sys.exit(f"xcrun metallib shim: no prebuilt metallib for {{in_path}} (sha256={{sha}}). Regenerate Source/prebuilt/dxmt-shaders/.")
    src_art = shader_dir / entry["metallib"]

out_path.parent.mkdir(parents=True, exist_ok=True)
shutil.copyfile(src_art, out_path)
PY
fi
exec "$@"
""")
    xcrun.chmod(0o755)

    codesign = bin_dir / "codesign"
    codesign.write_text("""#!/usr/bin/env bash
ent=""
target=""
while [ $# -gt 0 ]; do
  case "$1" in
    --entitlements) ent="$2"; shift 2 ;;
    -s|--sign) shift 2 ;;
    --force|-f|-v|--verbose) shift ;;
    -*) shift ;;
    *) target="$1"; shift ;;
  esac
done
if [ -n "$ent" ]; then
  exec rcodesign sign --entitlements-xml-path "$ent" "$target"
else
  exec rcodesign sign "$target"
fi
""")
    codesign.chmod(0o755)

    prefix = "arm64-apple-darwin24-"
    links = {
        f"{prefix}gcc": bin_dir / "darwin-clang",
        f"{prefix}cc": bin_dir / "darwin-clang",
        f"{prefix}g++": bin_dir / "darwin-clang++",
        f"{prefix}c++": bin_dir / "darwin-clang++",
        f"{prefix}clang": bin_dir / "darwin-clang",
        f"{prefix}clang++": bin_dir / "darwin-clang++",
        f"{prefix}ar": bin_dir / "darwin-ar",
        f"{prefix}ranlib": bin_dir / "darwin-ranlib",
        f"{prefix}strip": bin_dir / "darwin-strip",
        f"{prefix}pkg-config": bin_dir / "darwin-pkg-config",
        f"{prefix}nm": Path("/usr/bin/llvm-nm"),
        f"{prefix}objcopy": Path("/usr/bin/llvm-objcopy"),
        f"{prefix}ld": Path("/usr/bin/ld64.lld"),
    }
    for lname, tgt in links.items():
        lp = bin_dir / lname
        if lp.exists() or lp.is_symlink():
            lp.unlink()
        os.symlink(tgt, lp)

    cross_ini = work / "darwin-arm64-cross.ini"
    cross_ini.write_text(f"""[binaries]
c = '{bin_dir}/darwin-clang'
cpp = '{bin_dir}/darwin-clang++'
objc = '{bin_dir}/darwin-clang'
objcpp = '{bin_dir}/darwin-clang++'
ar = '{bin_dir}/darwin-ar'
ranlib = '{bin_dir}/darwin-ranlib'
strip = '{bin_dir}/darwin-strip'
pkg-config = '{bin_dir}/darwin-pkg-config'
pkgconfig = '{bin_dir}/darwin-pkg-config'
glslang = '/usr/bin/glslangValidator'

[built-in options]
c_args = ['-I{brew}/include', '-mmacosx-version-min={DEPLOY_TARGET}']
cpp_args = ['-I{brew}/include', '-mmacosx-version-min={DEPLOY_TARGET}']
objc_args = ['-I{brew}/include', '-mmacosx-version-min={DEPLOY_TARGET}']
objcpp_args = ['-I{brew}/include', '-mmacosx-version-min={DEPLOY_TARGET}']
c_link_args = ['-L{brew}/lib', '-mmacosx-version-min={DEPLOY_TARGET}']
cpp_link_args = ['-L{brew}/lib', '-mmacosx-version-min={DEPLOY_TARGET}']
objc_link_args = ['-L{brew}/lib', '-mmacosx-version-min={DEPLOY_TARGET}']
objcpp_link_args = ['-L{brew}/lib', '-mmacosx-version-min={DEPLOY_TARGET}']

[host_machine]
system = 'darwin'
subsystem = 'macos'
cpu_family = 'aarch64'
cpu = 'aarch64'
endian = 'little'

[properties]
needs_exe_wrapper = true
""")
    return bin_dir, res_dir, cross_ini


def build_monitor_blob(hv: Path, tmp_eng: Path) -> Path:
    """Build freestanding ARM64 EL1 monitor at exact PRIV_VA segments and emit monitor_blob.c."""
    mon_dir = tmp_eng / "monitor"
    mon_dir.mkdir(parents=True, exist_ok=True)
    vec_src = (hv / "Monitor/vectors.s").read_text(encoding="utf-8")
    vec_elf = vec_src.replace(
        ".section __TEXT,__text,regular,pure_instructions",
        '.section .text,"ax",@progbits',
    ).replace(
        ".section __EL0,__stubs,regular,pure_instructions",
        '.section .el0,"ax",@progbits',
    )
    vec_elf = re.sub(r"\b_(mon_[A-Za-z0-9_]+|stub_[A-Za-z0-9_]+)\b", r"\1", vec_elf)
    vec_s = mon_dir / "vectors_elf.s"
    vec_s.write_text(vec_elf, encoding="utf-8")

    ld_script = mon_dir / "monitor.ld"
    ld_script.write_text("""ENTRY(mon_init)
SECTIONS {
  . = 0xF00000000000;
  .text : { *(.text .text.*) *(.rodata .rodata.*) }
  . = 0xF00000200000;
  .data : { *(.data .data.*) *(.bss .bss.* COMMON) }
  . = 0xF00000400000;
  .el0 : { *(.el0 .el0.*) }
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
""", encoding="utf-8")

    mon_o = mon_dir / "monitor.o"
    vec_o = mon_dir / "vectors.o"
    mon_elf = mon_dir / "monitor.elf"
    run([
        "/usr/bin/clang", "-target", "aarch64-none-elf", "-march=armv8.5-a+crc", "-O2",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-mgeneral-regs-only",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-ffixed-x18",
        "-Wall", "-Wextra", "-Wno-unused-function",
        f"-I{hv / 'Sources/CEngine/include'}",
        "-c", str(hv / "Monitor/monitor.c"), "-o", str(mon_o),
    ])
    run([
        "/usr/bin/clang", "-target", "aarch64-none-elf", "-march=armv8.5-a+crc",
        "-c", str(vec_s), "-o", str(vec_o),
    ])
    run([
        "/usr/bin/ld.lld", "-nostdlib", "-static", "-T", str(ld_script),
        "-o", str(mon_elf), str(vec_o), str(mon_o),
    ])

    elf_bytes = mon_elf.read_bytes()
    e_phoff = struct.unpack_from("<Q", elf_bytes, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf_bytes, 54)
    va_names = {
        0xF00000000000: (b"__TEXT", 5, 5),
        0xF00000200000: (b"__DATA", 3, 3),
        0xF00000400000: (b"__EL0", 5, 5),
    }
    segs = []
    for i in range(e_phnum):
        p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, _align = struct.unpack_from(
            "<IIQQQQQQ", elf_bytes, e_phoff + i * e_phentsize
        )
        if p_type != 1:
            continue
        name, maxp, initp = va_names[p_vaddr]
        data = elf_bytes[p_offset:p_offset + p_filesz]
        if p_memsz > p_filesz:
            data += b"\x00" * (p_memsz - p_filesz)
        segs.append((name, p_vaddr, max(p_memsz, len(data)), data, maxp, initp))

    nm_out = subprocess.check_output(["/usr/bin/llvm-nm", "--defined-only", str(mon_elf)], text=True)
    syms = []
    sym_map = {}
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] in ("T", "t", "D", "d", "B", "b", "R", "r"):
            addr = int(parts[0], 16)
            sname = parts[2]
            sym_map[sname] = addr
            if parts[1] in ("T", "t"):
                syms.append(("_" + sname, addr))

    for req in ("mon_init", "mon_vectors", "mon_enter_guest"):
        if req not in sym_map:
            raise RuntimeError(f"Missing required monitor symbol {req} in monitor.elf")

    ncmds = len(segs) + 1
    sizeofcmds = len(segs) * 72 + 24
    file_off = 4096
    payload = bytearray(file_off)
    lc_buf = bytearray()
    for name, vmaddr, vmsize, data, maxp, initp in segs:
        aligned_off = (file_off + 15) & ~15
        payload.extend(b"\x00" * (aligned_off - len(payload)))
        payload.extend(data)
        lc_buf.extend(struct.pack(
            "<II16sQQQQIIII",
            0x19, 72, name.ljust(16, b"\x00"),
            vmaddr, vmsize, aligned_off, len(data), maxp, initp, 0, 0,
        ))
        file_off = len(payload)

    symoff = (len(payload) + 7) & ~7
    payload.extend(b"\x00" * (symoff - len(payload)))
    strtab = bytearray(b"\x00")
    nlist_buf = bytearray()
    for sname, addr in syms:
        strx = len(strtab)
        strtab.extend(sname.encode("utf-8") + b"\x00")
        nlist_buf.extend(struct.pack("<IBBHQ", strx, 0x0F, 1, 0, addr))
    payload.extend(nlist_buf)
    stroff = len(payload)
    payload.extend(strtab)

    lc_buf.extend(struct.pack("<IIIIII", 0x2, 24, symoff, len(syms), stroff, len(strtab)))
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 5, ncmds, sizeofcmds, 1, 0)
    payload[0:32] = hdr
    payload[32:32 + len(lc_buf)] = lc_buf

    macho_bytes = bytes(payload)
    (mon_dir / "monitor.macho").write_bytes(macho_bytes)
    blob_c = mon_dir / "monitor_blob.c"
    hex_rows = []
    for i in range(0, len(macho_bytes), 16):
        hex_rows.append("  " + ", ".join(f"0x{b:02x}" for b in macho_bytes[i:i + 16]) + ",")
    blob_c.write_text(
        '// Generated by build-release-linux.py from Monitor/.\n'
        '#include "monitor_blob.h"\n'
        'static const unsigned char blob[] = {\n'
        + "\n".join(hex_rows) + "\n};\n"
        'const unsigned char *engine_monitor_macho_ptr(void) { return blob; }\n'
        'long engine_monitor_macho_size(void) { return sizeof blob; }\n'
        f'const unsigned long long engine_sym_mon_init = 0x{sym_map["mon_init"]:x}ULL;\n'
        f'const unsigned long long engine_sym_mon_vectors = 0x{sym_map["mon_vectors"]:x}ULL;\n'
        f'const unsigned long long engine_sym_mon_enter_guest = 0x{sym_map["mon_enter_guest"]:x}ULL;\n',
        encoding="utf-8",
    )
    print(f"Generated monitor_blob.c ({len(macho_bytes)} bytes Mach-O, mon_init=0x{sym_map['mon_init']:x})", flush=True)
    return blob_c


def build_hybrid_engine(
    repo: Path, work: Path, sdk: Path, bin_dir: Path, res_dir: Path, jobs: int,
    swift_cache: Path | None = None,
) -> Path:
    print("=== [Stage 1/4] Cross-compiling HybridEngine (CEngine + Swift Engine -> libEngine.a) ===", flush=True)
    hv = repo / "Source/HybridHypervisor"
    cengine = hv / "Sources/CEngine"
    eng_pkg = work / "HybridEngine/Package"
    tmp_eng = work / "tmp-eng"
    for d in (eng_pkg, tmp_eng):
        if d.exists():
            shutil.rmtree(d)
    (eng_pkg / ".build/release").mkdir(parents=True)
    (eng_pkg / "Sources/CEngine").mkdir(parents=True)
    (tmp_eng / "obj").mkdir(parents=True)
    (tmp_eng / "swift-obj").mkdir(parents=True)
    (tmp_eng / "mod").mkdir(parents=True)
    (tmp_eng / "cengine-mod").mkdir(parents=True)
    shutil.copytree(cengine / "include", eng_pkg / "Sources/CEngine/include")

    monitor_blob_c = build_monitor_blob(hv, tmp_eng)

    cc = str(bin_dir / "darwin-clang")
    c_files = [p for p in sorted(cengine.rglob("*.c")) if p.name != "monitor_blob.c"]
    c_files.append(monitor_blob_c)

    def compile_c(src: Path):
        rel = src.name if src == monitor_blob_c else str(src.relative_to(cengine)).replace("/", "_")
        out = tmp_eng / "obj" / f"{rel}.o"
        subprocess.run([
            cc, "-O2", "-march=armv8.5-a+crc",
            f"-I{cengine / 'include'}",
            f"-I{cengine / 'third_party/zydis'}",
            f"-I{cengine / 'third_party/box64'}",
            "-c", str(src), "-o", str(out),
        ], check=True)
        return out

    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as ex:
        c_objs = sorted(ex.map(compile_c, c_files))

    (tmp_eng / "cengine-mod/module.modulemap").write_text(
        f'module CEngine {{\n    umbrella "{cengine / "include"}"\n    export *\n}}\n'
    )

    swift_files = sorted((hv / "Sources/Engine").glob("*.swift"))
    swift_obj_dir = tmp_eng / "swift-obj"
    swift_objs = [swift_obj_dir / f"{f.stem}.o" for f in swift_files]
    mod_path = tmp_eng / "mod/Engine.swiftmodule"

    # Content-addressed module cache key: swiftc version + target + SDK + flags + *.swift + CEngine/include/**
    h = hashlib.sha256()
    h.update(run(["swiftc", "--version"], capture=True).encode("utf-8"))
    h.update(f"\0{TARGET_TRIPLE}\0{sdk.name}\0-O -whole-module-optimization -parse-as-library -disable-emit-type-malloc-for-coro-frame\0".encode("utf-8"))
    for meta_name in ("SDKSettings.json", "SDKSettings.plist"):
        mp = sdk / meta_name
        if mp.is_file():
            h.update(meta_name.encode("utf-8") + b"\0" + mp.read_bytes() + b"\0")
    for f in swift_files:
        h.update(f.name.encode("utf-8") + b"\0" + f.read_bytes() + b"\0")
    inc_root = cengine / "include"
    for hp in sorted(inc_root.rglob("*")):
        if hp.is_file():
            h.update(str(hp.relative_to(inc_root)).encode("utf-8") + b"\0" + hp.read_bytes() + b"\0")
    swift_key = h.hexdigest()[:32]

    cache_hit = False
    cache_entry = (swift_cache / "objects" / swift_key) if swift_cache else None
    if cache_entry and (cache_entry / "Engine.swiftmodule").is_file() and all((cache_entry / o.name).is_file() for o in swift_objs):
        shutil.copyfile(cache_entry / "Engine.swiftmodule", mod_path)
        total_bytes = mod_path.stat().st_size
        for o in swift_objs:
            shutil.copyfile(cache_entry / o.name, o)
            total_bytes += o.stat().st_size
        cache_hit = True
        print(f"Reusing cached Swift Engine module (key={swift_key[:12]}, {len(swift_objs)} objs, {total_bytes / 1024:.1f} KiB)", flush=True)

    if not cache_hit:
        ofm_path = tmp_eng / "swift-ofm.json"
        ofm_data = {str(f): {"object": str(swift_obj_dir / f"{f.stem}.o")} for f in swift_files}
        ofm_path.write_text(json.dumps(ofm_data, indent=2), encoding="utf-8")
        mc_dir = (swift_cache / "module-cache") if swift_cache else (tmp_eng / "module-cache")
        mc_dir.mkdir(parents=True, exist_ok=True)
        run([
            "swiftc",
            "-target", TARGET_TRIPLE,
            "-sdk", str(sdk),
            "-resource-dir", str(res_dir),
            "-module-cache-path", str(mc_dir),
            "-I", str(sdk / "usr/lib/swift/shims"),
            "-I", str(tmp_eng / "cengine-mod"),
            "-Xcc", f"-I{cengine / 'include'}",
            "-Xcc", f"-I{cengine / 'third_party/zydis'}",
            "-Xcc", f"-I{cengine / 'third_party/box64'}",
            "-Xfrontend", "-disable-emit-type-malloc-for-coro-frame",
            "-module-name", "Engine",
            "-O", "-whole-module-optimization", "-num-threads", str(max(1, jobs)),
            "-parse-as-library",
            "-output-file-map", str(ofm_path),
            "-emit-object", "-emit-module",
            "-emit-module-path", str(mod_path),
            *[str(f) for f in swift_files],
        ])
        if cache_entry:
            tmp_stage = cache_entry.parent / f".tmp-{swift_key}-{os.getpid()}"
            if tmp_stage.exists():
                shutil.rmtree(tmp_stage)
            tmp_stage.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(mod_path, tmp_stage / "Engine.swiftmodule")
            for o in swift_objs:
                shutil.copyfile(o, tmp_stage / o.name)
            if cache_entry.exists():
                shutil.rmtree(cache_entry)
            tmp_stage.rename(cache_entry)
            # Keep only the 4 most recent module snapshots to cap cache growth
            entries = sorted(
                [p for p in cache_entry.parent.iterdir() if p.is_dir() and not p.name.startswith(".")],
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
            for old in entries[4:]:
                shutil.rmtree(old, ignore_errors=True)
            print(f"Cached Swift Engine module (key={swift_key[:12]}, {len(swift_objs)} objs)", flush=True)

    lib_a = eng_pkg / ".build/release/libEngine.a"
    run(["llvm-ar", "rcs", str(lib_a), *[str(o) for o in swift_objs], *[str(o) for o in c_objs]])
    print(f"Built {lib_a} ({lib_a.stat().st_size / (1024*1024):.2f} MiB)", flush=True)
    return eng_pkg


def compute_aero_stamp(repo: Path) -> str:
    h = hashlib.sha256()
    h.update(f"dxvk={DXVK_COMMIT}\0dxbc-spirv={DXBC_SPIRV_COMMIT}\0".encode("utf-8"))
    for rel_dir in ("Source/vendor/wsishim", "Source/patches/aero"):
        d = repo / rel_dir
        if not d.is_dir():
            raise RuntimeError(f"Missing vendored aero directory: {d}")
        for p in sorted(d.rglob("*")):
            if p.is_file():
                h.update(str(p.relative_to(repo)).encode("utf-8") + b"\0" + p.read_bytes() + b"\0")
    return h.hexdigest()[:32]


def build_aero_runtime(repo: Path, work: Path, brew: Path, bin_dir: Path, cross_ini: Path, aero_dir: Path, jobs: int):
    print("=== [Stage 2/4] Staging/Building aero-runtime (MoltenVK + Vulkan + vendored WSI + DXVK) ===", flush=True)
    (aero_dir / "lib").mkdir(parents=True, exist_ok=True)
    (aero_dir / "share/vulkan/icd.d").mkdir(parents=True, exist_ok=True)

    # Always stage MoltenVK & Vulkan Loader from Homebrew arm64 bottles
    mvk_dst = aero_dir / "lib/libMoltenVK.dylib"
    shutil.copyfile(brew / "opt/molten-vk/lib/libMoltenVK.dylib", mvk_dst)
    mvk_dst.chmod(0o755)
    run(["llvm-install-name-tool", "-id", "@rpath/libMoltenVK.dylib", str(mvk_dst)])

    for cand in (
        brew / "opt/molten-vk/etc/vulkan/icd.d/MoltenVK_icd.json",
        brew / "opt/molten-vk/share/vulkan/icd.d/MoltenVK_icd.json",
    ):
        if cand.is_file():
            shutil.copyfile(cand, aero_dir / "share/vulkan/icd.d/MoltenVK_icd.json")
            break

    for vf in sorted((brew / "opt/vulkan-loader/lib").glob("libvulkan*.dylib")):
        dst = aero_dir / "lib" / vf.name
        if dst.exists() or dst.is_symlink():
            dst.unlink()
        if vf.is_symlink():
            os.symlink(os.path.basename(os.readlink(vf)), dst)
        else:
            shutil.copyfile(vf, dst)
            dst.chmod(0o755)
            run(["llvm-install-name-tool", "-id", "@rpath/libvulkan.1.dylib", str(dst)])

    aero_stamp = compute_aero_stamp(repo)
    stamp_file = aero_dir / ".build-stamp"
    required_libs = (
        aero_dir / "lib/libdxvk_d3d9.0.dylib",
        aero_dir / "lib/libdxvk_d3d11.0.dylib",
        aero_dir / "lib/libdxvk_dxgi.0.dylib",
        aero_dir / "lib/libvmsvga3d_wsi.dylib",
    )
    if (
        stamp_file.is_file()
        and stamp_file.read_text(encoding="utf-8").strip() == aero_stamp
        and all(p.is_file() for p in required_libs)
    ):
        print(f"Reusing cached DXVK + WSI in {aero_dir} (stamp={aero_stamp[:12]})", flush=True)
        return

    aero_work = work / "aero-build"
    if aero_work.exists():
        shutil.rmtree(aero_work)
    aero_work.mkdir(parents=True)

    wsi_c = repo / "Source/vendor/wsishim/vmsvga3d_wsi_shim.c"
    patches_dir = repo / "Source/patches/aero"
    if not wsi_c.is_file():
        raise RuntimeError(f"Missing vendored WSI shim source: {wsi_c}")
    run([
        str(bin_dir / "darwin-clang"), "-O2", "-dynamiclib",
        "-o", str(aero_dir / "lib/libvmsvga3d_wsi.dylib"),
        "-install_name", "@rpath/libvmsvga3d_wsi.dylib",
        str(wsi_c),
    ])

    dxvk_dir = aero_work / "dxvk"
    run(["git", "clone", "--recursive", "https://github.com/doitsujin/dxvk.git", str(dxvk_dir)])
    run(["git", "checkout", DXVK_COMMIT], cwd=dxvk_dir)
    run(["git", "submodule", "update", "--init", "--recursive"], cwd=dxvk_dir)
    if (dxvk_dir / "subprojects/dxbc-spirv").is_dir():
        run(["git", "checkout", DXBC_SPIRV_COMMIT], cwd=dxvk_dir / "subprojects/dxbc-spirv")
    for pname in ("dxvk-macos.patch", "dxvk-async-pipelines.patch", "dxvk-d3d9-dref-split.patch"):
        pf = patches_dir / pname
        if not pf.is_file():
            raise RuntimeError(f"Missing vendored DXVK patch: {pf}")
        subprocess.run(["patch", "-p1"], cwd=dxvk_dir, input=pf.read_bytes(), check=True)
    pf = patches_dir / "dxbc-spirv-dref.patch"
    if not pf.is_file():
        raise RuntimeError(f"Missing vendored dxbc-spirv patch: {pf}")
    subprocess.run(["patch", "-p1"], cwd=dxvk_dir / "subprojects/dxbc-spirv", input=pf.read_bytes(), check=True)
    pf = patches_dir / "libdisplay-info-macos.patch"
    if pf.is_file() and (dxvk_dir / "subprojects/libdisplay-info").is_dir():
        subprocess.run(["patch", "-p1"], cwd=dxvk_dir / "subprojects/libdisplay-info", input=pf.read_bytes(), check=False)

    run([
        "meson", "setup", "build-cross",
        "--cross-file", str(cross_ini),
        "--buildtype", "release",
        "-Dnative_sdl2=enabled",
        "-Dnative_glfw=disabled",
        f"-Dc_args=-I{brew}/include -mmacosx-version-min={DEPLOY_TARGET}",
        f"-Dcpp_args=-I{brew}/include -mmacosx-version-min={DEPLOY_TARGET}",
    ], cwd=dxvk_dir)
    run(["ninja", "-C", "build-cross", f"-j{jobs}"], cwd=dxvk_dir)
    for rel in (
        "build-cross/src/d3d9/libdxvk_d3d9.0.dylib",
        "build-cross/src/d3d11/libdxvk_d3d11.0.dylib",
        "build-cross/src/dxgi/libdxvk_dxgi.0.dylib",
    ):
        src_d = dxvk_dir / rel
        if not src_d.is_file():
            raise RuntimeError(f"Expected DXVK build output missing: {src_d}")
        dst_d = aero_dir / "lib" / src_d.name
        shutil.copyfile(src_d, dst_d)
        dst_d.chmod(0o755)
        subprocess.run(["llvm-install-name-tool", "-add_rpath", "@loader_path", str(dst_d)], check=False)
    stamp_file.write_text(aero_stamp + "\n", encoding="utf-8")
    print(f"Built & stamped aero-runtime (stamp={aero_stamp[:12]})", flush=True)


def build_qemu(repo: Path, work: Path, sdk: Path, brew: Path, bin_dir: Path, eng_pkg: Path, gpu_dir: Path, jobs: int):
    print("=== [Stage 3/4] Cross-compiling QEMU (qemu-system-x86_64 + qemu-img + qemu-nbd) ===", flush=True)
    q_build = work / "qemu-build"
    if q_build.exists():
        shutil.rmtree(q_build)
    q_build.mkdir(parents=True)

    prefix = "arm64-apple-darwin24-"
    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env["MACOSX_DEPLOYMENT_TARGET"] = DEPLOY_TARGET

    # Dedicated QEMU pkg-config wrapper: sees gpu_dir/lib/pkgconfig + brew/lib/pkgconfig + sdk-pkgconfig,
    # NEVER isolated openssl@3 or llvm@15 (strict GPLv2-only QEMU license boundary).
    qemu_pkgcfg = bin_dir / "darwin-qemu-pkg-config"
    sdk_pc = work / "sdk-pkgconfig"
    pc_dirs = f"{gpu_dir}/lib/pkgconfig:{brew}/lib/pkgconfig:{brew}/share/pkgconfig:{sdk_pc}"
    qemu_pkgcfg.write_text(
        "#!/usr/bin/env bash\n"
        f'export PKG_CONFIG_LIBDIR="{pc_dirs}"\n'
        f'export PKG_CONFIG_PATH="{pc_dirs}"\n'
        'exec /usr/bin/pkg-config "$@"\n',
        encoding="utf-8",
    )
    qemu_pkgcfg.chmod(0o755)
    env["PKG_CONFIG"] = str(qemu_pkgcfg)
    env["PKG_CONFIG_LIBDIR"] = pc_dirs
    env["PKG_CONFIG_PATH"] = pc_dirs

    angle_inc = gpu_dir / "include/angle"
    run([
        str(repo / "Source/vendor/qemu/configure"),
        f"--cross-prefix={prefix}",
        f"--cc={bin_dir}/{prefix}clang",
        f"--cxx={bin_dir}/{prefix}clang++",
        f"--objcc={bin_dir}/{prefix}clang",
        "--host-cc=/usr/bin/clang",
        "--cpu=aarch64",
        "--target-list=x86_64-softmmu",
        "--enable-tcg",
        "--disable-hvf",
        "--disable-cocoa",
        "--disable-sdl",
        "--enable-pixman",
        "--enable-slirp",
        "--enable-coreaudio",
        "--enable-libusb",
        "--enable-gnutls",
        "--enable-png",
        "--enable-vmnet",
        "--enable-tpm",
        "--enable-zstd",
        "--enable-opengl",
        "--enable-virglrenderer",
        "--enable-tools",
        "--disable-pvg",
        "--disable-docs",
        "--disable-guest-agent",
        "--disable-werror",
        "--disable-rust",
        "--disable-plugins",
        "--disable-tests",
        "--disable-nettle",
        f"--extra-cflags=-I{angle_inc} -I{gpu_dir}/include -I{brew}/include -mmacosx-version-min={DEPLOY_TARGET}",
        f"--extra-cxxflags=-I{angle_inc} -I{gpu_dir}/include -I{brew}/include -mmacosx-version-min={DEPLOY_TARGET}",
        f"--extra-objcflags=-I{angle_inc} -I{gpu_dir}/include -I{brew}/include -mmacosx-version-min={DEPLOY_TARGET}",
        f"--extra-ldflags=-L{gpu_dir}/lib -L{brew}/lib -L{sdk}/usr/lib/swift -mmacosx-version-min={DEPLOY_TARGET}",
        "-Dvmsvga3d=enabled",
        "-Dvmport_ext=enabled",
        f"-Dhvdbt_engine={eng_pkg}",
        f"--python={sys.executable}",
    ], cwd=q_build, env=env)

    run(["ninja", "-C", str(q_build), f"-j{jobs}", "qemu-system-x86_64", "qemu-img", "qemu-nbd"], env=env)

    # Enforce strict GPLv2-only QEMU separation: never link Apache-2.0 OpenSSL or libtpms into QEMU.
    q_bin = q_build / "qemu-system-x86_64"
    for dep in macho_deps(q_bin):
        dep_name = Path(dep).name.lower()
        if any(bad in dep_name for bad in ("libcrypto", "libssl", "libtpms", "libswtpm")):
            raise RuntimeError(f"GPLv2 license boundary violation: qemu-system-x86_64 linked {dep}")

    return q_bin, q_build / "qemu-img", q_build / "qemu-nbd"


def compile_xcstrings(vim_src: Path, res_dir: Path):
    for xc in sorted(vim_src.glob("*.xcstrings")):
        data = json.loads(xc.read_text(encoding="utf-8"))
        src_lang = data.get("sourceLanguage", "en")
        by_lang = {src_lang: {}, "zh-Hans": {}}
        for key, entry in data.get("strings", {}).items():
            locs = entry.get("localizations", {})
            for lang in list(by_lang.keys()):
                val = locs.get(lang, {}).get("stringUnit", {}).get("value")
                if val is None and lang == src_lang:
                    val = key
                if val is not None:
                    by_lang[lang][key] = val
        for lang, table in by_lang.items():
            if not table:
                continue
            lproj = res_dir / f"{lang}.lproj"
            lproj.mkdir(parents=True, exist_ok=True)
            (lproj / f"{xc.stem}.strings").write_bytes(plistlib.dumps(table, fmt=plistlib.FMT_BINARY))


def build_appkit_and_package(
    repo: Path, work: Path, bin_dir: Path, brew: Path,
    q_bin: Path, q_img: Path, q_nbd: Path, aero_dir: Path, gpu_dir: Path, ntdeploy_dir: Path,
    out_app: Path, dist_dir: Path, jobs: int, xp_iso: Path | None,
):
    print("=== [Stage 4/4] Cross-compiling AppKit, Relocating, Signing & Packaging ===", flush=True)
    src = repo / "Source"
    vim_src = src / "VirtualIntelMac"
    qemu_src = src / "vendor/qemu"
    prebuilt_ui = src / "prebuilt/ui"
    cc = str(bin_dir / "darwin-clang")

    if out_app.exists():
        shutil.rmtree(out_app)
    contents = out_app / "Contents"
    res = contents / "Resources"
    runtime = res / "Runtime"
    for d in (contents / "MacOS", res / "Base.lproj", runtime / "Firmware"):
        d.mkdir(parents=True, exist_ok=True)

    # 1. Compile all AppKit .m + .c files
    obj_dir = work / "tmp-appkit-obj"
    mod_cache = work / "tmp-appkit-modcache"
    if obj_dir.exists():
        shutil.rmtree(obj_dir)
    obj_dir.mkdir(parents=True)
    mod_cache.mkdir(parents=True, exist_ok=True)

    m_files = sorted(vim_src.glob("*.m"))
    c_files = sorted(vim_src.glob("*.c"))

    def compile_one(p: Path):
        o = obj_dir / f"{p.stem}.o"
        if p.suffix == ".m":
            cmd = [
                cc, "-O2", "-fobjc-arc", "-fobjc-weak",
                "-fmodules", f"-fmodules-cache-path={mod_cache}",
                f"-mmacosx-version-min={DEPLOY_TARGET}",
                f"-I{vim_src}", "-c", str(p), "-o", str(o),
            ]
        else:
            cmd = [
                cc, "-O2", "-std=gnu11",
                f"-mmacosx-version-min={DEPLOY_TARGET}",
                f"-I{vim_src}", "-c", str(p), "-o", str(o),
            ]
        subprocess.run(cmd, check=True)
        return o

    objs = [compile_one(m_files[0])]
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as ex:
        objs.extend(ex.map(compile_one, m_files[1:] + c_files))
    objs.sort()

    frameworks = [
        "Foundation", "AppKit", "AVFoundation", "ApplicationServices",
        "Carbon", "CoreAudio", "CoreFoundation", "CoreGraphics", "CoreVideo",
        "DiskArbitration", "GameController", "IOKit", "IOSurface", "Metal", "QuartzCore",
        "Security", "ServiceManagement", "SystemConfiguration",
        "UniformTypeIdentifiers", "vmnet",
    ]
    fw_args = [x for fw in frameworks for x in ("-framework", fw)]
    app_bin = contents / "MacOS/ChimeraVM"
    run([
        cc, "-O2", "-fobjc-arc", f"-mmacosx-version-min={DEPLOY_TARGET}",
        *[str(o) for o in objs], *fw_args,
        "-weak_framework", "MetalFX",
        "-lbsm", "-lcompression", "-lz", "-lobjc",
        "-o", str(app_bin),
    ])

    # 2. Cleanroom-compile Info.plist, AppIcon.icns, Assets.car, MainMenu.nib, and .xcstrings natively on Linux!
    tools_dir = Path(__file__).resolve().parent
    run([
        sys.executable, str(tools_dir / "gen-info-plist.py"),
        "--app-info", str(src / "support/App-Info.plist"),
        "--pbxproj", str(src / "VirtualIntelMac.xcodeproj/project.pbxproj"),
        "--repo", str(repo),
        "--min-macos", DEPLOY_TARGET,
        "--out", str(contents / "Info.plist"),
    ])
    (contents / "PkgInfo").write_text("APPL????")
    run([
        sys.executable, str(tools_dir / "gen-icns.py"),
        "--icon", str(vim_src / "AppIcon.icon"),
        "--out", str(res / "AppIcon.icns"),
    ])
    run([
        sys.executable, str(tools_dir / "xcassets2car.py"),
        "--xcassets", str(vim_src / "Assets.xcassets"),
        "--out", str(res / "Assets.car"),
    ])
    run([
        sys.executable, str(tools_dir / "xib2nib.py"),
        "--xib", str(vim_src / "Base.lproj/MainMenu.xib"),
        "--out", str(res / "Base.lproj/MainMenu.nib"),
    ])
    for lproj in ("en.lproj", "zh-Hans.lproj"):
        if (vim_src / lproj).is_dir():
            shutil.copytree(vim_src / lproj, res / lproj, dirs_exist_ok=True)
    compile_xcstrings(vim_src, res)
    for plist_name in ("HostInstallTimings.plist", "InstallerCatalog.plist"):
        if (vim_src / plist_name).is_file():
            shutil.copyfile(vim_src / plist_name, res / plist_name)
    support_src = vim_src / "Support"
    if support_src.is_dir():
        shutil.copytree(support_src, res / "Support", dirs_exist_ok=True)

    # 3. Copy & relocate QEMU, vim-deploy, libexec helpers (virgl_render_server, swtpm),
    #    VirtIO-GPU/Neptune dylibs, and all transitive non-system dylibs.
    bin_out = runtime / "bin"
    libexec_out = runtime / "libexec"
    lib_out = runtime / "lib"
    bin_out.mkdir(parents=True, exist_ok=True)
    libexec_out.mkdir(parents=True, exist_ok=True)
    lib_out.mkdir(parents=True, exist_ok=True)
    copied = {}
    queue = []
    relocated = []
    search_lib_dirs = [
        gpu_dir / "lib",
        brew / "lib",
        brew / "opt/openssl@3/lib",
    ]

    for src_bin in (q_bin.resolve(), q_img.resolve(), q_nbd.resolve(), (ntdeploy_dir / "vim-deploy").resolve()):
        dst_bin = bin_out / src_bin.name
        shutil.copyfile(src_bin, dst_bin)
        dst_bin.chmod(0o755)
        queue.append((src_bin, dst_bin, False))
        relocated.append(dst_bin)

    for helper_name in ("virgl_render_server", "swtpm"):
        src_h = (gpu_dir / "libexec" / helper_name).resolve()
        dst_h = libexec_out / helper_name
        shutil.copyfile(src_h, dst_h)
        dst_h.chmod(0o755)
        queue.append((src_h, dst_h, False))
        relocated.append(dst_h)

    for gpu_lib_name in (
        "libEGL.dylib",
        "libGLESv2.dylib",
        "libepoxy.0.dylib",
        "libvirglrenderer.1.dylib",
        "libdxmt-native.dylib",
        "libd3dmetal-native.dylib",
    ):
        src_l = (gpu_dir / "lib" / gpu_lib_name).resolve()
        if not src_l.is_file():
            raise FileNotFoundError(f"Missing required GPU runtime dylib: {src_l}")
        dst_l = lib_out / src_l.name
        copied[src_l.name] = src_l
        shutil.copyfile(src_l, dst_l)
        dst_l.chmod(0o755)
        queue.append((src_l, dst_l, True))
        relocated.append(dst_l)

    while queue:
        orig, dest, is_dylib = queue.pop(0)
        orig_id = macho_id(orig) if is_dylib else None
        orig_rpaths = macho_rpaths(orig)
        if is_dylib and orig_id:
            subprocess.run(["llvm-install-name-tool", "-id", f"@loader_path/{dest.name}", str(dest)], check=True)
        for dep in macho_deps(orig):
            if (is_dylib and orig_id and dep == orig_id) or dep.startswith(("/System/Library/", "/usr/lib/")):
                continue
            resolved = None
            if dep.startswith("@loader_path/"):
                cand = (orig.parent / dep[len("@loader_path/"):]).resolve()
                if cand.is_file():
                    resolved = cand
            elif dep.startswith("@rpath/"):
                rel = dep[len("@rpath/"):]
                for rp in orig_rpaths:
                    base = rp.replace("@loader_path", str(orig.parent)).replace("@executable_path", str(orig.parent))
                    cand = (Path(base) / rel).resolve()
                    if cand.is_file():
                        resolved = cand
                        break
                if not resolved:
                    for sd in search_lib_dirs:
                        cand = (sd / rel).resolve()
                        if cand.is_file():
                            resolved = cand
                            break
            else:
                cand = Path(dep)
                if cand.is_file():
                    resolved = cand.resolve()
                else:
                    for sd in search_lib_dirs:
                        cand2 = (sd / cand.name).resolve()
                        if cand2.is_file():
                            resolved = cand2
                            break
            if not resolved or not resolved.is_file():
                raise RuntimeError(f"Unresolved non-system dylib {dep!r} in {orig}")
            target = lib_out / resolved.name
            if resolved.name not in copied:
                copied[resolved.name] = resolved
                shutil.copyfile(resolved, target)
                target.chmod(0o755)
                queue.append((resolved, target, True))
                relocated.append(target)
            rel_ref = "@loader_path/" + os.path.relpath(target, dest.parent)
            if dep != rel_ref:
                subprocess.run(["llvm-install-name-tool", "-change", dep, rel_ref, str(dest)], check=True)

    for link_name, target_name in (
        ("libepoxy.dylib", "libepoxy.0.dylib"),
        ("libvirglrenderer.dylib", "libvirglrenderer.1.dylib"),
    ):
        lp = lib_out / link_name
        if (lib_out / target_name).is_file() and not lp.exists() and not lp.is_symlink():
            os.symlink(target_name, lp)

    work_prefix = str(work.resolve())
    for b in relocated:
        strip_dev_rpaths(b, work_prefix)

    # 4. Bundle pc-bios, OVMF (x64 + IA32), DeploymentLicenses, Drivers/viogpu3d, aero-runtime, optional XP tools ISO
    dest_bios = runtime / "pc-bios"
    dest_bios.mkdir(parents=True, exist_ok=True)
    for pat in ("*.rom", "bios*.bin", "vgabios*.bin", "kvmvapic.bin", "linuxboot*.bin", "multiboot*.bin", "pvh.bin", "README"):
        for item in sorted((qemu_src / "pc-bios").glob(pat)):
            if item.is_file():
                shutil.copyfile(item, dest_bios / item.name)
    for sub in ("keymaps", "descriptors"):
        if (qemu_src / "pc-bios" / sub).is_dir():
            shutil.copytree(qemu_src / "pc-bios" / sub, dest_bios / sub, dirs_exist_ok=True)
    for fw_name in ("OVMF_CODE.fd", "OVMF_VARS.fd", "OVMF_IA32_CODE.fd", "OVMF_IA32_VARS.fd"):
        fw_src = src / "prebuilt/firmware" / fw_name
        if fw_src.is_file():
            shutil.copyfile(fw_src, runtime / "Firmware" / fw_name)
    if (ntdeploy_dir / "licenses").is_dir():
        shutil.copytree(ntdeploy_dir / "licenses", runtime / "DeploymentLicenses", dirs_exist_ok=True)

    viogpu_src = src / "drivers/viogpu3d"
    for pkg in ("win2022-pkg", "win7-pkg"):
        pkg_src = viogpu_src / pkg
        if (pkg_src / "viogpu3d.inf").is_file():
            pkg_dst = runtime / "Drivers/viogpu3d" / pkg
            pkg_dst.mkdir(parents=True, exist_ok=True)
            for entry in sorted(pkg_src.iterdir()):
                if entry.is_file() and not entry.name.startswith("."):
                    shutil.copyfile(entry, pkg_dst / entry.name)

    dest_aero = runtime / "aero-runtime"
    dest_aero_lib = dest_aero / "lib"
    dest_aero_icd = dest_aero / "share/vulkan/icd.d"
    dest_aero_lib.mkdir(parents=True, exist_ok=True)
    dest_aero_icd.mkdir(parents=True, exist_ok=True)
    aero_libs = []
    brew_prefix = str(brew.resolve())
    for entry in sorted((aero_dir / "lib").iterdir()):
        if entry.is_symlink():
            lp = dest_aero_lib / entry.name
            if lp.exists() or lp.is_symlink():
                lp.unlink()
            os.symlink(os.path.basename(os.readlink(entry)), lp)
        elif entry.is_file() and entry.suffix == ".dylib":
            df = dest_aero_lib / entry.name
            shutil.copyfile(entry, df)
            df.chmod(0o755)
            cur_id = macho_id(df)
            if cur_id and not cur_id.startswith("@rpath/"):
                subprocess.run(["llvm-install-name-tool", "-id", f"@loader_path/{df.name}", str(df)], check=True)
            strip_dev_rpaths(df, work_prefix)
            for dep in macho_deps(df):
                if dep.startswith(brew_prefix):
                    src_d = Path(dep).resolve()
                    tgt_d = dest_aero_lib / src_d.name
                    if not tgt_d.exists():
                        shutil.copyfile(src_d, tgt_d)
                        tgt_d.chmod(0o755)
                        subprocess.run(["llvm-install-name-tool", "-id", f"@loader_path/{tgt_d.name}", str(tgt_d)], check=True)
                        strip_dev_rpaths(tgt_d, work_prefix)
                        aero_libs.append(tgt_d)
                    subprocess.run(["llvm-install-name-tool", "-change", dep, f"@loader_path/{tgt_d.name}", str(df)], check=True)
            aero_libs.append(df)

    icd_txt = (aero_dir / "share/vulkan/icd.d/MoltenVK_icd.json").read_text()
    (dest_aero_icd / "MoltenVK_icd.json").write_text(
        re.sub(r'"library_path"\s*:\s*"[^"]*"', '"library_path": "../../../lib/libMoltenVK.dylib"', icd_txt)
    )

    if xp_iso and xp_iso.is_file():
        (runtime / "GuestTools").mkdir(parents=True, exist_ok=True)
        shutil.copyfile(xp_iso, runtime / "GuestTools/VMware-Tools-XP-winPreVista.iso")

    # 5. Bottom-up codesigning via rcodesign with Hypervisor entitlement on qemu-system-x86_64
    ent = qemu_src / "accel/hvf/entitlements.plist"
    if not ent.is_file():
        ent = src / "HybridHypervisor/Engine.entitlements"
    for item in sorted(set(relocated + aero_libs)):
        if item.parent in (bin_out, libexec_out):
            continue
        subprocess.run(["rcodesign", "sign", str(item)], check=True, stdout=subprocess.DEVNULL)
    for helper in ("virgl_render_server", "swtpm"):
        subprocess.run(["rcodesign", "sign", str(libexec_out / helper)], check=True, stdout=subprocess.DEVNULL)
    for tool in ("qemu-img", "qemu-nbd", "vim-deploy"):
        subprocess.run(["rcodesign", "sign", str(bin_out / tool)], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["rcodesign", "sign", "--entitlements-xml-path", str(ent), str(bin_out / "qemu-system-x86_64")], check=True, stdout=subprocess.DEVNULL)
    run([
        "rcodesign", "sign",
        "--entitlements-xml-path", f"Contents/Resources/Runtime/bin/qemu-system-x86_64:{ent}",
        str(out_app),
    ])

    # 6. Package .zip + RockRidge .dmg (zero HFS+ detritus) + SHA256SUMS
    dist_dir.mkdir(parents=True, exist_ok=True)
    zip_stage = work / "tmp-zip-stage"
    dmg_stage = work / "tmp-dmg-stage"
    for st in (zip_stage, dmg_stage):
        if st.exists():
            shutil.rmtree(st)
    pkg_dir = zip_stage / "ChimeraVM"
    pkg_dir.mkdir(parents=True)
    shutil.copytree(out_app, pkg_dir / "ChimeraVM.app", symlinks=True)
    dmg_stage.mkdir(parents=True)
    shutil.copytree(out_app, dmg_stage / "ChimeraVM.app", symlinks=True)
    os.symlink("/Applications", dmg_stage / "Applications")

    webloc = src / "support/How to Open ChimeraVM.webloc"
    for doc in ("README.md", "LICENSE"):
        if (repo / doc).is_file():
            shutil.copyfile(repo / doc, pkg_dir / doc)
            shutil.copyfile(repo / doc, dmg_stage / doc)
    if webloc.is_file():
        shutil.copyfile(webloc, pkg_dir / webloc.name)
        shutil.copyfile(webloc, dmg_stage / webloc.name)

    zip_path = dist_dir / "ChimeraVM-arm64.zip"
    dmg_path = dist_dir / "ChimeraVM-arm64.dmg"
    for p in (zip_path, dmg_path):
        if p.exists():
            p.unlink()
    run(["zip", "-r", "-y", "-q", str(zip_path), "ChimeraVM"], cwd=zip_stage)
    run(["xorriso", "-as", "mkisofs", "-V", "ChimeraVM", "-iso-level", "3", "-rock", "-o", str(dmg_path), str(dmg_stage)])

    lines = []
    for p in (zip_path, dmg_path):
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        lines.append(f"{h}  {p.name}")
    (dist_dir / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    print(f"PACKAGED OK: {zip_path.name} ({zip_path.stat().st_size/(1024*1024):.1f} MiB), {dmg_path.name} ({dmg_path.stat().st_size/(1024*1024):.1f} MiB)", flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--sdk", type=Path, required=True)
    ap.add_argument("--brew-sysroot", type=Path, required=True)
    ap.add_argument("--aero-runtime", type=Path, required=True)
    ap.add_argument("--gpu-runtime", type=Path, default=None)
    ap.add_argument("--ntdeploy-cache", type=Path, default=None)
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--output-app", type=Path, required=True)
    ap.add_argument("--dist", type=Path, required=True)
    ap.add_argument("--xp-vmware-tools-iso", type=Path, default=None)
    ap.add_argument("--swift-cache", type=Path, default=None)
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    args = ap.parse_args()

    repo = args.repo.resolve()
    sdk = args.sdk.resolve()
    brew = args.brew_sysroot.resolve()
    aero_dir = args.aero_runtime.resolve()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    gpu_dir = (args.gpu_runtime.resolve() if args.gpu_runtime else (work / "gpu-runtime")).resolve()
    ntdeploy_dir = (args.ntdeploy_cache.resolve() if args.ntdeploy_cache else (work / "ntdeploy-cache")).resolve()
    swift_cache = (
        args.swift_cache.resolve()
        if args.swift_cache
        else (Path(os.environ["SWIFT_CACHE_DIR"]).resolve() if os.environ.get("SWIFT_CACHE_DIR") else None)
    )

    bin_dir, res_dir, cross_ini = setup_toolchain(work, sdk, brew)

    tools_dir = Path(__file__).resolve().parent
    sys.path.insert(0, str(tools_dir))
    import importlib.util

    def load_helper(fname: str):
        spec = importlib.util.spec_from_file_location(fname.replace("-", "_").replace(".py", ""), tools_dir / fname)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    nt_mod = load_helper("build-ntdeploy-linux.py")
    gpu_mod = load_helper("build-gpu-runtime-linux.py")

    # Overlap independent cross-builds (aero-runtime, ntdeploy, GPU+vTPM runtime, HybridEngine)
    # before QEMU links against HybridEngine + virglrenderer/libepoxy/ANGLE.
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        aero_fut = pool.submit(
            build_aero_runtime, repo, work, brew, bin_dir, cross_ini, aero_dir, args.jobs
        )
        nt_fut = pool.submit(
            nt_mod.build_ntdeploy, repo, work, sdk, bin_dir, ntdeploy_dir, max(2, args.jobs // 2)
        )
        eng_fut = pool.submit(
            build_hybrid_engine, repo, work, sdk, bin_dir, res_dir, args.jobs, swift_cache
        )
        gpu_mod.build_gpu_and_vtpm_runtime(
            repo, work, sdk, brew, bin_dir, cross_ini, gpu_dir, args.jobs
        )
        eng_pkg = eng_fut.result()
        q_bin, q_img, q_nbd = build_qemu(repo, work, sdk, brew, bin_dir, eng_pkg, gpu_dir, args.jobs)
        aero_fut.result()
        nt_fut.result()

    build_appkit_and_package(
        repo, work, bin_dir, brew, q_bin, q_img, q_nbd, aero_dir, gpu_dir, ntdeploy_dir,
        args.output_app.resolve(), args.dist.resolve(), args.jobs, args.xp_vmware_tools_iso,
    )


if __name__ == "__main__":
    main()
