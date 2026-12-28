#!/usr/bin/env python3
"""Build pinned static arm64 libusb-1.0 + libusbredir{parser,host} dependencies.

Used by build-host-runtime.py for QEMU --enable-usb-redir and by
build-usb-helper.py for the arm64 SMJobBless privileged USB helper.

Sources come exclusively from the vendored archive/tree in Source/vendor/ and are
installed into an isolated prefix (Source/Build/USBDeps-arm64/arm64) so Homebrew
dynamic libraries are never pulled into the privileged helper or QEMU usb-redir.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import deployment_target
from usb_dependency_state import apply_libusb_patches, usb_inputs_hash

LIBUSB_LICENSE = "arm64/share/licenses/libusb-LGPL-2.1.txt"
REQUIRED_REL_PATHS: tuple[str, ...] = (
    "arm64/lib/libusb-1.0.a",
    "arm64/lib/libusbredirparser.a",
    "arm64/lib/libusbredirhost.a",
    "arm64/lib/pkgconfig/libusb-1.0.pc",
    "arm64/lib/pkgconfig/libusbredirparser-0.5.pc",
    "arm64/lib/pkgconfig/libusbredirhost.pc",
    "arm64/include/libusb-1.0/libusb.h",
    "arm64/include/usbredirfilter.h",
    "arm64/include/usbredirhost.h",
    "arm64/include/usbredirparser.h",
    "arm64/include/usbredirproto.h",
    LIBUSB_LICENSE,
)

STAMP_NAME = ".usb-inputs-sha256"
OUTPUT_MANIFEST_NAME = "arm64/.usb-outputs-sha256.json"
WORK_NAME = ".vag-usb-deps-work"
OWNER_NAME = ".vag-usb-deps-owner"
OWNER = b"Virtual Aero Glass USB dependency builder v1\n"


def _only_usb_outputs(root: Path) -> bool:
    # Tarballs may contain only (part of) arm64/, without a receipt.
    files = ({Path(rel) for rel in REQUIRED_REL_PATHS}
             | {Path(OUTPUT_MANIFEST_NAME), Path("arm64/lib/libusb-1.0.la")})
    directories = {parent for path in files for parent in path.parents}
    for path in root.rglob("*"):
        if path.is_symlink() or (not path.is_dir() and not path.is_file()):
            return False
        if path.relative_to(root) not in (directories if path.is_dir() else files):
            return False
    return True


def _check_destination(root: Path) -> None:
    owner, stamp = root / OWNER_NAME, root / STAMP_NAME
    if root.exists() and not root.is_dir():
        raise RuntimeError(f"USB dependency destination is not a directory: {root}")
    for path in (owner, stamp):
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise RuntimeError(f"Unsafe USB dependency marker: {path}")
    if owner.exists() and owner.read_bytes() != OWNER:
        raise RuntimeError(f"Unrecognized USB dependency owner: {owner}")
    if root.exists() and not owner.exists() and not stamp.exists() and not _only_usb_outputs(root):
        raise RuntimeError(f"Refusing to touch unrelated directory {root}; select an empty USBDeps prefix")
    for rel in (*REQUIRED_REL_PATHS, OUTPUT_MANIFEST_NAME):
        path = root
        for part in Path(rel).parts:
            path /= part
            if path.is_symlink():
                raise RuntimeError(f"Refusing to follow symlink in USB dependency outputs: {path}")


def _verified_archive(source: Path) -> Path:
    archive = source / "vendor/qemu-dependency-sources.tar.gz"
    expected = (source / "vendor/qemu-dependency-sources.sha256").read_text(encoding="utf-8").split()[0]
    if hashlib.sha256(archive.read_bytes()).hexdigest() != expected:
        raise RuntimeError(f"Dependency source archive checksum mismatch: {archive}")
    return archive


def stage_usb_licenses(source: Path, app: Path, deps_root: Path) -> None:
    """Stage QEMU GPLv2, libusb/usbredir LGPLv2.1, and third-party notices in every runtime bundle."""
    notices = app / "Contents/Resources/Licenses"
    notices.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source / "vendor/usbredir/COPYING.LIB", notices / "usbredir-LGPL-2.1.txt")
    qemu_license = source / "vendor/qemu/COPYING"
    if not qemu_license.is_file() or not qemu_license.stat().st_size:
        raise FileNotFoundError(f"Missing QEMU GPLv2 license text: {qemu_license}")
    shutil.copyfile(qemu_license, notices / "QEMU-GPL-2.0.txt")
    third_party_notices = source.parent / "THIRD_PARTY_NOTICES.md"
    if not third_party_notices.exists():
        # ChimeraVM ships a component-specific notice in its helper sources.
        third_party_notices = source / "USBHelper/THIRD_PARTY_NOTICES.md"
    if not third_party_notices.is_file() or not third_party_notices.stat().st_size:
        raise FileNotFoundError(f"Missing third-party notices document: {third_party_notices}")
    shutil.copyfile(third_party_notices, notices / "THIRD_PARTY_NOTICES.md")
    installed = deps_root / LIBUSB_LICENSE
    destination = notices / installed.name
    if installed.is_file() and installed.stat().st_size:
        shutil.copyfile(installed, destination)
    else:
        with tarfile.open(_verified_archive(source)) as stream:
            member = stream.getmember("libusb/COPYING")
            if not member.isfile() or not member.size:
                raise RuntimeError("Invalid libusb/COPYING in pinned source archive")
            with stream.extractfile(member) as license_file:
                destination.write_bytes(license_file.read())


def is_system_dep(dep: str) -> bool:
    return os.path.normpath(dep).startswith(('/System/Library/', '/usr/lib/'))


def otool_deps(path: Path) -> list[str]:
    out = subprocess.check_output(['otool', '-L', '-arch', 'all', str(path)], text=True)
    deps = []
    for line in out.splitlines():
        # Skip each architecture header as well as the leading filename.
        if line.strip() and not line.rstrip().endswith(':'):
            deps.append(line.strip().split(' (compatibility version ', 1)[0])
    return list(dict.fromkeys(deps))


def _load_metadata(path: Path) -> tuple[list[str], set[str]]:
    """Read both LC_RPATH and the image's own ID, which otool -L lists as a dependency."""
    out = subprocess.check_output(['otool', '-l', '-arch', 'all', str(path)], text=True)
    rpaths = []
    ids = set()
    lines = out.splitlines()
    for i, line in enumerate(lines):
        cmd = line.strip()
        if cmd not in ('cmd LC_RPATH', 'cmd LC_ID_DYLIB'):
            continue
        for field in lines[i + 1:i + 5]:
            key, _, value = field.strip().partition(' ')
            value = value.split(' (offset', 1)[0]
            if cmd == 'cmd LC_RPATH' and key == 'path':
                rpaths.append(value)
                break
            if cmd == 'cmd LC_ID_DYLIB' and key == 'name':
                ids.add(value)
                break
    return list(dict.fromkeys(rpaths)), ids


def otool_rpaths(path: Path) -> list[str]:
    return _load_metadata(path)[0]


def reject_dynamic_usb(requester: Path, dependency: str) -> None:
    if re.match(r"^(?:libusb(?:redir|[-.]|$)|usbredir)", Path(dependency).name, re.I):
        raise RuntimeError(f"Expected static libusb/usbredir linkage in {requester}, found dynamic {dependency}")


def verify_qemu_linkage(executable: Path, search_dirs=(), *, bundle: Path | None = None) -> None:
    """Follow the non-system dylib closure, including inherited LC_RPATH entries."""
    executable = executable.resolve()
    pending = [(executable, tuple(search_dirs))]
    seen = set()
    while pending:
        path, inherited = pending.pop()
        if path in seen:
            continue
        seen.add(path)
        if bundle is not None and not path.is_relative_to(bundle.resolve()):
            raise RuntimeError(f"Dependency outside the app bundle: {path}")
        reject_dynamic_usb(path, path.name)
        gpl_forbidden = ('libcrypto', 'libssl', 'libtpms', 'libswtpm')
        if any(bad in path.name.lower() for bad in gpl_forbidden):
            raise RuntimeError(f"GPLv2 license boundary violation in {executable}: transitive dependency {path}")
        deps = otool_deps(path)
        for dep in deps:
            reject_dynamic_usb(path, dep)
            if any(bad in Path(dep).name.lower() for bad in gpl_forbidden):
                raise RuntimeError(f"GPLv2 license boundary violation in {path}: {dep}")

        def expand(value):
            return Path(value.replace('@loader_path', str(path.parent))
                             .replace('@executable_path', str(executable.parent)))

        local_rpaths, image_ids = _load_metadata(path)
        rpaths = tuple(expand(rp) for rp in local_rpaths) + inherited
        for dep in deps:
            if is_system_dep(dep) or dep in image_ids:
                continue
            if dep.startswith('@rpath/'):
                candidates = [directory / dep[len('@rpath/'):] for directory in rpaths]
            else:
                candidates = [expand(dep)]
            target = next((p.resolve() for p in candidates if p.is_file()), None)
            if target is None:
                raise RuntimeError(f"Cannot resolve non-system dependency {dep} required by {path}")
            pending.append((target, rpaths))


def compute_usb_deps_fingerprint(source: Path) -> str:
    """Return a stable SHA-256 covering libusb/usbredir inputs and this builder."""
    source = Path(source).resolve()
    digest = hashlib.sha256()
    digest.update(usb_inputs_hash(source).encode("utf-8"))
    digest.update(b"\0build_usb_deps.py\0")
    builder_script = source / "scripts/build_usb_deps.py"
    if not builder_script.is_file():
        builder_script = Path(__file__).resolve()
    digest.update(builder_script.read_bytes())
    return digest.hexdigest()


def _missing_outputs(root: Path) -> list[str]:
    missing = []
    for rel in REQUIRED_REL_PATHS:
        path = root / rel
        if not path.is_file() or not path.stat().st_size:
            missing.append(rel)
    return missing


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_output_manifest(deps_root: Path, expected_fp: str) -> None:
    manifest_path = deps_root / OUTPUT_MANIFEST_NAME
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    outputs = {rel: _sha256_file(deps_root / rel) for rel in REQUIRED_REL_PATHS}
    payload = {"fingerprint": expected_fp, "outputs": outputs}
    manifest_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _verify_output_manifest(deps_root: Path, expected_fp: str) -> bool:
    manifest_path = deps_root / OUTPUT_MANIFEST_NAME
    if not manifest_path.is_file() or manifest_path.is_symlink():
        return False
    try:
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False
    if not isinstance(payload, dict) or payload.get("fingerprint") != expected_fp:
        return False
    outputs = payload.get("outputs")
    if not isinstance(outputs, dict) or set(outputs.keys()) != set(REQUIRED_REL_PATHS):
        return False
    for rel in REQUIRED_REL_PATHS:
        expected_digest = outputs.get(rel)
        if not isinstance(expected_digest, str) or len(expected_digest) != 64:
            return False
        if _sha256_file(deps_root / rel) != expected_digest:
            return False
    return True


def usb_deps_outputs_ready(deps_root: Path, source: Path | None = None) -> bool:
    """Return True when all static USB libraries/headers/pc files exist (and match authenticated digests if source given)."""
    deps_root = Path(deps_root)
    _check_destination(deps_root)
    if _missing_outputs(deps_root):
        return False
    if source is None:
        return True
    stamp = deps_root / STAMP_NAME
    if not stamp.is_file():
        return False
    expected_fp = compute_usb_deps_fingerprint(source)
    if stamp.read_bytes().strip() != expected_fp.encode("ascii"):
        return False
    return _verify_output_manifest(deps_root, expected_fp)


def _run(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> None:
    print("+", " ".join(str(c) for c in cmd), flush=True)
    subprocess.run([str(c) for c in cmd], cwd=cwd, env=env, check=True)


def build_usb_deps(
    source: Path,
    deps_root: Path,
    jobs: int | None = None,
    force_rebuild: bool = False,
) -> Path:
    """Build pinned static arm64 libusb-1.0 (patched) and libusbredir{parser,host}."""
    source = Path(source).resolve()
    deps_root = Path(deps_root).resolve()
    jobs = max(1, jobs or os.cpu_count() or 4)

    if force_rebuild:
        _check_destination(deps_root)
    elif usb_deps_outputs_ready(deps_root, source):
        print(f"USB dependencies already up to date in {deps_root}; skipping rebuild.", flush=True)
        return deps_root

    expected_fp = compute_usb_deps_fingerprint(source)
    archive = _verified_archive(source)
    deps_root.mkdir(parents=True, exist_ok=True)
    # Never clean a caller's Sources/ or an unmarked work directory. Every
    # cache miss starts from pristine sources, including removed patches.
    work = deps_root / WORK_NAME
    if work.is_symlink() or work.exists():
        marker = work / OWNER_NAME
        if (work.is_symlink() or marker.is_symlink() or not marker.is_file()
                or marker.read_bytes() != OWNER or (work / STAMP_NAME).exists()):
            raise RuntimeError(f"Refusing to delete unowned USB dependency work directory: {work}")
        shutil.rmtree(work)
    owner = deps_root / OWNER_NAME
    if not owner.exists():
        owner.write_bytes(OWNER)
    work.mkdir()
    (work / OWNER_NAME).write_bytes(OWNER)
    src_root = work / "Sources"
    src_root.mkdir()
    with tarfile.open(archive) as stream:
        members = [m for m in stream.getmembers() if m.name == "libusb" or m.name.startswith("libusb/")]
        stream.extractall(src_root, members=members, filter="data")
    apply_libusb_patches(source, src_root)

    arch = "arm64"
    prefix = work / arch
    pc_dir = prefix / "lib/pkgconfig"
    license_file = work / LIBUSB_LICENSE
    license_file.parent.mkdir(parents=True)
    shutil.copyfile(src_root / "libusb/COPYING", license_file)
    pkg_config = shutil.which("pkgconf") or shutil.which("pkg-config")
    meson_bin = shutil.which("meson")
    ninja_bin = shutil.which("ninja")
    if not pkg_config or not meson_bin or not ninja_bin:
        raise RuntimeError("pkg-config/pkgconf, meson, and ninja are required to build USB dependencies.")

    sdk = subprocess.check_output(["xcrun", "--sdk", "macosx", "--show-sdk-path"], text=True).strip()
    flags = ["-arch", arch, "-mmacosx-version-min=11.0", "-isysroot", sdk]

    env = dict(
        os.environ,
        PKG_CONFIG=str(pkg_config),
        PKG_CONFIG_LIBDIR=str(pc_dir),
        PKG_CONFIG_PATH="",
        MACOSX_DEPLOYMENT_TARGET="11.0",
        CC="clang",
        CXX="clang++",
        CFLAGS=" ".join(flags),
        CXXFLAGS=" ".join(flags),
        LDFLAGS=" ".join(flags),
    )
    for var in ("CPPFLAGS", "CPATH", "LIBRARY_PATH"):
        env.pop(var, None)

    # 1. Static libusb-1.0 (arm64, with Darwin bulk-stream cancel patch)
    libusb_build = work / f"{arch}-libusb"
    libusb_build.mkdir()
    # Autoconf compares the raw triplets before canonicalizing CPU aliases.
    build_cpu = platform.machine()
    if build_cpu == "arm64":
        build_cpu = "aarch64"
    _run(
        [
            str(src_root / "libusb/configure"),
            f"--prefix={prefix}",
            "--host=aarch64-apple-darwin",
            f"--build={build_cpu}-apple-darwin",
            "--disable-shared",
            "--enable-static",
            "--disable-examples-build",
            "--disable-tests-build",
        ],
        cwd=libusb_build,
        env=env,
    )
    for sym in deployment_target.undefine_unavailable(libusb_build / "config.h", "HAVE_", arch):
        print(f"{arch}: {sym} unavailable on macOS 11.0; using fallback", flush=True)
    _run(["make", f"-j{jobs}"], cwd=libusb_build, env=env)
    _run(["make", "install"], cwd=libusb_build, env=env)

    # 2. Static libusbredirparser + libusbredirhost (arm64)
    machine = work / f"{arch}.ini"
    machine_text = (
        "[binaries]\n"
        "c = ['clang']\n"
        "cpp = ['clang++']\n"
        "objc = ['clang']\n"
        "ar = 'ar'\n"
        "strip = 'strip'\n"
        f"pkg-config = {pkg_config!r}\n"
        "[host_machine]\n"
        "system = 'darwin'\n"
        "subsystem = 'macos'\n"
        "kernel = 'xnu'\n"
        "cpu_family = 'aarch64'\n"
        "cpu = 'arm64'\n"
        "endian = 'little'\n"
        "[properties]\n"
        "needs_exe_wrapper = true\n"
        "[built-in options]\n"
        f"c_args = {flags!r}\n"
        f"cpp_args = {flags!r}\n"
        f"objc_args = {flags!r}\n"
        f"objc_link_args = {flags!r}\n"
        f"c_link_args = {flags!r}\n"
        f"cpp_link_args = {flags!r}\n"
        f"pkg_config_path = {[str(pc_dir)]!r}\n"
    )
    machine.write_text(machine_text, encoding="utf-8")
    usbredir_build = work / f"{arch}-usbredir"
    _run(
        [
            meson_bin, "setup", str(usbredir_build), str(source / "vendor/usbredir"),
            "--cross-file", str(machine),
            "--prefix", str(prefix),
            "--libdir=lib",
            "--default-library=static",
            "--buildtype=release",
            "-Dtools=disabled",
            "-Dtests=disabled",
        ],
        env=env,
    )
    _run([ninja_bin, "-C", str(usbredir_build), f"-j{jobs}"], env=env)
    _run([meson_bin, "install", "-C", str(usbredir_build), "--no-rebuild"], env=env)

    missing = _missing_outputs(work)
    if missing:
        raise RuntimeError(f"USB dependency build missing expected outputs: {missing}")

    # Rewrite pkg-config prefix to be relocatable (${pcfiledir}/../..) so cached
    # USBDeps-arm64 archives work across different checkout/runner paths in CI.
    for pc_name in ("libusb-1.0.pc", "libusbredirparser-0.5.pc", "libusbredirhost.pc"):
        pc_file = pc_dir / pc_name
        lines = pc_file.read_text(encoding="utf-8").splitlines()
        rewritten = [
            "prefix=${pcfiledir}/../.." if line.startswith("prefix=") else line
            for line in lines
        ]
        pc_file.write_text("\n".join(rewritten) + "\n", encoding="utf-8")

    # Publish only the declared outputs. Invalidate the previous receipt
    # before replacing the first file so an interrupted install is never ready.
    if compute_usb_deps_fingerprint(source) != expected_fp:
        raise RuntimeError("USB dependency inputs changed during the build; retry")
    _check_destination(deps_root)
    stamp = deps_root / STAMP_NAME
    manifest = deps_root / OUTPUT_MANIFEST_NAME
    stamp.unlink(missing_ok=True)
    manifest.unlink(missing_ok=True)
    for rel in REQUIRED_REL_PATHS:
        destination = deps_root / rel
        destination.parent.mkdir(parents=True, exist_ok=True)
        (work / rel).replace(destination)
    _write_output_manifest(deps_root, expected_fp)
    stamp.write_text(expected_fp + "\n", encoding="utf-8")
    return deps_root


if __name__ == "__main__":
    import argparse

    source_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=source_root / "Build/USBDeps-arm64")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    parser.add_argument("--rebuild", action="store_true")
    cli_args = parser.parse_args()
    build_usb_deps(source_root, cli_args.output, jobs=cli_args.jobs, force_rebuild=cli_args.rebuild)
