#!/usr/bin/env python3
"""Package self-contained Virtual Aero Glass Runtime (QEMU, Neptune/DXMT/ANGLE, Guest Tools ISO) into an .app."""
import argparse
from collections import deque
import os
from pathlib import Path
import shutil
import subprocess
import sys

SYSTEM_PREFIXES = ('/System/Library/', '/usr/lib/')


def is_system_dep(dep: str) -> bool:
    return dep.startswith(SYSTEM_PREFIXES)


def otool_deps(path: Path) -> list[str]:
    out = subprocess.check_output(['otool', '-L', str(path)], text=True)
    deps = []
    for idx, line in enumerate(out.splitlines()):
        line = line.strip()
        if idx == 0 or not line:
            continue
        dep = line.split(' (', 1)[0]
        if dep:
            deps.append(dep)
    return deps


def otool_rpaths(path: Path) -> list[str]:
    out = subprocess.check_output(['otool', '-l', str(path)], text=True)
    rpaths = []
    lines = out.splitlines()
    for i, line in enumerate(lines):
        if line.strip() == 'cmd LC_RPATH':
            for j in range(i + 1, min(i + 5, len(lines))):
                s = lines[j].strip()
                if s.startswith('path '):
                    rpaths.append(s[5:].split(' (offset', 1)[0])
                    break
    return rpaths


def resolve_dep_path(dep: str, requester: Path, search_dirs: list[Path]) -> Path | None:
    if is_system_dep(dep):
        return None
    if dep.startswith('@rpath/'):
        name = dep[len('@rpath/'):]
        for d in [requester.parent, *search_dirs]:
            cand = d / name
            if cand.exists():
                return cand.resolve()
        return None
    if dep.startswith('@loader_path/'):
        cand = requester.parent / dep[len('@loader_path/'):]
        return cand.resolve() if cand.exists() else None
    p = Path(dep)
    if p.exists():
        return p.resolve()
    for d in search_dirs:
        cand = d / p.name
        if cand.exists():
            return cand.resolve()
    return None


def copy_pc_bios(qemu_build: Path, qemu_src: Path, dst_bios: Path) -> None:
    dst_bios.mkdir(parents=True, exist_ok=True)
    src_bios = qemu_src / 'pc-bios'
    for pattern in ('*.bin', '*.rom', '*.fd'):
        for item in src_bios.glob(pattern):
            if item.is_file():
                shutil.copy2(item, dst_bios / item.name)
    keymaps = src_bios / 'keymaps'
    if keymaps.is_dir():
        shutil.copytree(keymaps, dst_bios / 'keymaps', dirs_exist_ok=True)
    built_bios = qemu_build / 'pc-bios'
    if built_bios.is_dir():
        for sub in ('optionrom', 'descriptors'):
            s = built_bios / sub
            if s.is_dir():
                shutil.copytree(s, dst_bios / sub, dirs_exist_ok=True)


def relocate_macho(path: Path, runtime_lib: Path, is_dylib: bool, search_dirs: list[Path],
                   copied_libs: dict[str, Path], queue: deque[Path]) -> None:
    path.chmod(0o755)
    deps = otool_deps(path)
    if is_dylib:
        subprocess.run(['install_name_tool', '-id', f'@rpath/{path.name}', str(path)], check=True)
    for dep in deps:
        if is_system_dep(dep):
            continue
        dep_name = Path(dep).name
        if is_dylib and dep_name == path.name and dep.startswith('@rpath/'):
            continue
        if dep_name not in copied_libs:
            resolved = resolve_dep_path(dep, path, search_dirs)
            if not resolved:
                raise RuntimeError(f'Cannot resolve non-system dependency {dep} required by {path}')
            dst = runtime_lib / dep_name
            if not dst.exists():
                shutil.copy2(resolved, dst)
                dst.chmod(0o755)
            copied_libs[dep_name] = dst
            queue.append(dst)
        target = f'@rpath/{dep_name}'
        if dep != target:
            subprocess.run(['install_name_tool', '-change', dep, target, str(path)], check=True)

    desired_rpath = '@loader_path' if is_dylib else '@loader_path/../lib'
    existing = otool_rpaths(path)
    for rp in existing:
        if rp != desired_rpath:
            subprocess.run(['install_name_tool', '-delete_rpath', rp, str(path)], check=True)
    if desired_rpath not in existing:
        subprocess.run(['install_name_tool', '-add_rpath', desired_rpath, str(path)], check=True)


def bundle_sdl3_if_needed(rt_lib: Path, copied_libs: dict[str, Path],
                          queue: deque[Path], search_dirs: list[Path]) -> None:
    """Bundle libSDL3 for Homebrew sdl2-compat which dlopen()s @loader_path/libSDL3.dylib at load time."""
    needs_sdl3 = False
    for name, lib_path in copied_libs.items():
        if name.startswith('libSDL2') and lib_path.is_file():
            if b'libSDL3.dylib' in lib_path.read_bytes():
                needs_sdl3 = True
                break
    if not needs_sdl3 or ('libSDL3.0.dylib' in copied_libs and (rt_lib / 'libSDL3.dylib').exists()):
        return

    sdl3_dirs = [
        *search_dirs,
        Path('/opt/homebrew/opt/sdl3/lib'),
        Path('/opt/homebrew/lib'),
        Path('/usr/local/opt/sdl3/lib'),
        Path('/usr/local/lib'),
    ]
    resolved_sdl3: Path | None = None
    for candidate_name in ('libSDL3.0.dylib', 'libSDL3.dylib'):
        for d in sdl3_dirs:
            cand = d / candidate_name
            if cand.exists():
                resolved_sdl3 = cand.resolve()
                break
        if resolved_sdl3:
            break
    if not resolved_sdl3:
        raise FileNotFoundError(
            'sdl2-compat requires libSDL3.dylib, but libSDL3 was not found in Homebrew/system search paths'
        )

    dst = rt_lib / resolved_sdl3.name
    if not dst.exists():
        shutil.copy2(resolved_sdl3, dst)
        dst.chmod(0o755)
    copied_libs[resolved_sdl3.name] = dst
    queue.append(dst)

    unversioned = rt_lib / 'libSDL3.dylib'
    if resolved_sdl3.name != 'libSDL3.dylib' and not unversioned.exists():
        unversioned.symlink_to(resolved_sdl3.name)


def verify_portability(app: Path) -> None:
    forbidden = ('/opt/homebrew', '/usr/local/', '/Users/')
    magics = (b'\xca\xfe\xba\xbe', b'\xcf\xfa\xed\xfe', b'\xce\xfa\xed\xfe')
    for path in sorted(app.rglob('*')):
        if not path.is_file() or path.is_symlink():
            continue
        with path.open('rb') as f:
            if f.read(4) not in magics:
                continue
        for dep in otool_deps(path):
            if any(bad in dep for bad in forbidden):
                raise RuntimeError(f'Unrelocated external dependency in {path}: {dep}')
        for rp in otool_rpaths(path):
            if any(bad in rp for bad in forbidden):
                raise RuntimeError(f'External LC_RPATH in {path}: {rp}')


def main() -> int:
    source = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', type=Path, required=True, help='Input built .app bundle')
    parser.add_argument('--output', type=Path, required=True, help='Destination packaged .app bundle')
    parser.add_argument('--qemu-build', type=Path, default=source / 'Build/QEMU-arm64')
    parser.add_argument('--qemu-src', type=Path, default=source / 'vendor/qemu')
    parser.add_argument('--gpu-build', type=Path, default=source / 'Build/GPU-arm64')
    parser.add_argument('--guest-tools-iso', type=Path, help='Existing VirtualAeroGlassTools.iso path')
    parser.add_argument('--win7-drivers', type=Path, help='Signed Win7 pkgNNNNN directory for ISO build')
    parser.add_argument('--win7-agent', type=Path, help='vag-agent.exe path for ISO build')
    parser.add_argument('--without-guest-tools', action='store_true')
    parser.add_argument('--signing-identity', default='-')
    args = parser.parse_args()

    in_app = args.app.resolve()
    out_app = args.output.resolve()
    qemu_build = args.qemu_build.resolve()
    qemu_src = args.qemu_src.resolve()
    gpu_build = args.gpu_build.resolve()

    if out_app.exists():
        shutil.rmtree(out_app)
    out_app.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(['/usr/bin/ditto', str(in_app), str(out_app)], check=True)

    runtime = out_app / 'Contents/Resources/Runtime'
    rt_bin = runtime / 'bin'
    rt_lib = runtime / 'lib'
    rt_libexec = runtime / 'libexec'
    rt_bios = runtime / 'pc-bios'
    for d in (rt_bin, rt_lib, rt_libexec, rt_bios):
        d.mkdir(parents=True, exist_ok=True)

    # Copy QEMU binaries
    for name in ('qemu-system-x86_64', 'qemu-img'):
        src = qemu_build / name
        if not src.is_file():
            raise FileNotFoundError(f'Missing QEMU binary: {src}')
        shutil.copy2(src, rt_bin / name)

    # Copy QEMU BIOS/ROMs
    copy_pc_bios(qemu_build, qemu_src, rt_bios)

    # Copy Neptune/virgl/DXMT/ANGLE host graphics runtime
    render_server = gpu_build / 'libexec/virgl_render_server'
    if not render_server.is_file():
        raise FileNotFoundError(f'Missing virgl_render_server: {render_server}')
    shutil.copy2(render_server, rt_libexec / 'virgl_render_server')

    angle_lib = gpu_build / 'ANGLE.xcarchive/Products/usr/local/lib'
    gpu_libs = [
        gpu_build / 'lib/libvirglrenderer.1.dylib',
        gpu_build / 'lib/libdxmt-native.dylib',
        gpu_build / 'lib/libepoxy.0.dylib',
        angle_lib / 'libEGL.dylib',
        angle_lib / 'libGLESv2.dylib',
    ]
    copied_libs: dict[str, Path] = {}
    queue: deque[Path] = deque()
    for lib in gpu_libs:
        if not lib.is_file():
            raise FileNotFoundError(f'Missing GPU runtime dylib: {lib}')
        dst = rt_lib / lib.name
        shutil.copy2(lib.resolve(), dst)
        copied_libs[lib.name] = dst
        queue.append(dst)

    search_dirs = [gpu_build / 'lib', angle_lib]
    for bin_path in (rt_bin / 'qemu-system-x86_64', rt_bin / 'qemu-img', rt_libexec / 'virgl_render_server'):
        relocate_macho(bin_path, rt_lib, False, search_dirs, copied_libs, queue)

    while queue:
        lib_path = queue.popleft()
        relocate_macho(lib_path, rt_lib, True, search_dirs, copied_libs, queue)

    bundle_sdl3_if_needed(rt_lib, copied_libs, queue, search_dirs)
    while queue:
        lib_path = queue.popleft()
        relocate_macho(lib_path, rt_lib, True, search_dirs, copied_libs, queue)

    # Compatibility symlinks for dlopen unversioned names
    for link_name, target_name in (('libvirglrenderer.dylib', 'libvirglrenderer.1.dylib'),
                                   ('libepoxy.dylib', 'libepoxy.0.dylib')):
        link = rt_lib / link_name
        if not link.exists() and (rt_lib / target_name).exists():
            link.symlink_to(target_name)

    # Package Guest Tools ISO
    if not args.without_guest_tools:
        iso_dst = runtime / 'VirtualAeroGlassTools.iso'
        if args.guest_tools_iso:
            shutil.copy2(args.guest_tools_iso.resolve(), iso_dst)
        else:
            cmd = [sys.executable, str(source / 'scripts/build-win7-guest-tools-iso.py'), '--output', str(iso_dst)]
            if args.win7_drivers:
                cmd += ['--drivers', str(args.win7_drivers)]
            if args.win7_agent:
                cmd += ['--agent', str(args.win7_agent)]
            subprocess.run(cmd, check=True)

    # Verify zero external /opt/homebrew or checkout references
    verify_portability(out_app)

    # Sign inside-out
    identity = args.signing_identity or '-'
    sign_flags = ['codesign', '--force', '--sign', identity]
    if identity == '-':
        sign_flags += ['--timestamp=none']
    else:
        sign_flags += ['--options', 'runtime', '--timestamp']

    for dylib in sorted(rt_lib.glob('*.dylib')):
        if not dylib.is_symlink():
            subprocess.run(sign_flags + [str(dylib)], check=True)
    subprocess.run(sign_flags + [str(rt_libexec / 'virgl_render_server')], check=True)
    subprocess.run(sign_flags + [str(rt_bin / 'qemu-img')], check=True)
    qemu_entitlements = source / 'support/QEMU.entitlements'
    if not qemu_entitlements.is_file():
        qemu_entitlements = qemu_src / 'accel/hvf/entitlements.plist'
    subprocess.run(sign_flags + ['--entitlements', str(qemu_entitlements), str(rt_bin / 'qemu-system-x86_64')], check=True)

    helpers_dir = out_app / 'Contents/Helpers'
    if helpers_dir.is_dir():
        for entry in sorted(helpers_dir.iterdir()):
            if entry.suffix == '.app' and entry.is_dir():
                macos_dir = entry / 'Contents/MacOS'
                if macos_dir.is_dir():
                    for helper_bin in sorted(macos_dir.iterdir()):
                        if helper_bin.is_file() and not helper_bin.is_symlink():
                            subprocess.run(sign_flags + [str(helper_bin)], check=True)
                subprocess.run(sign_flags + [str(entry)], check=True)
            elif entry.is_file() and not entry.is_symlink():
                subprocess.run(sign_flags + [str(entry)], check=True)

    app_entitlements = source / 'support/App.entitlements'
    app_sign = list(sign_flags)
    if app_entitlements.is_file():
        app_sign += ['--entitlements', str(app_entitlements)]
    subprocess.run(app_sign + [str(out_app)], check=True)
    subprocess.run(['codesign', '--verify', '--deep', '--strict', str(out_app)], check=True)

    clean_env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': os.environ.get('HOME', '/tmp')}
    for smoke_bin in (rt_bin / 'qemu-system-x86_64', rt_bin / 'qemu-img'):
        res = subprocess.run([str(smoke_bin), '--version'], env=clean_env, capture_output=True, text=True)
        if res.returncode != 0:
            sys.stderr.write(res.stdout)
            sys.stderr.write(res.stderr)
            raise RuntimeError(f'Clean-environment smoke check failed for {smoke_bin} (rc={res.returncode})')

    print(f'Packaged self-contained runtime ({len(copied_libs)} relocated dylibs): {out_app}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
