#!/usr/bin/env python3
"""Reproducibly build HybridHypervisor, minimal QEMU, and Release ChimeraVM.app.

Bundles qemu-system-x86_64, qemu-img, transitive non-system dylibs, OVMF_CODE.fd,
x86 pc-bios firmware, and aero-runtime (DXVK / MoltenVK) inside
Contents/Resources/Runtime/, strips development rpaths, and codesigns with
com.apple.security.hypervisor.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile


def ensure_python_312():
    if sys.version_info >= (3, 12):
        return
    candidates = [os.environ.get('VIM_BUILD_PYTHON', ''), '/opt/homebrew/bin/python3', '/usr/local/bin/python3', shutil.which('python3') or '']
    candidates += [shutil.which('python3.' + str(m)) or '' for m in (15, 14, 13, 12)]
    candidates += [
        f'{prefix}/opt/python@3.{m}/bin/python3.{m}'
        for prefix in ('/opt/homebrew', '/usr/local')
        for m in (15, 14, 13, 12)
    ]
    for candidate in candidates:
        if not candidate or not Path(candidate).is_file():
            continue
        ok = subprocess.run(
            [candidate, '-c', 'import sys; sys.exit(sys.version_info < (3, 12))'],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode == 0
        if ok:
            os.execv(candidate, [candidate, *sys.argv])


def run(cmd, *, cwd=None, env=None, capture=False):
    text_cmd = [str(c) for c in cmd]
    if capture:
        return subprocess.check_output(text_cmd, cwd=cwd, env=env, text=True).strip()
    print('+', ' '.join(text_cmd), flush=True)
    subprocess.run(text_cmd, cwd=cwd, env=env, check=True)
    return ''


def macho_dependencies(path):
    out = run(['/usr/bin/otool', '-L', str(path)], capture=True)
    deps = []
    for line in out.splitlines()[1:]:
        line = line.strip()
        if not line or line.startswith('/'):
            dep = line.split(' (compatibility', 1)[0]
        else:
            dep = line.split(' (compatibility', 1)[0]
        if dep and dep not in deps:
            deps.append(dep)
    return deps


def macho_id(path):
    out = run(['/usr/bin/otool', '-D', str(path)], capture=True)
    lines = [ln.strip() for ln in out.splitlines()[1:] if ln.strip()]
    return lines[0] if lines else None


def macho_rpaths(path):
    lines = run(['/usr/bin/otool', '-l', str(path)], capture=True).splitlines()
    found = []
    for i, line in enumerate(lines):
        if line.strip() == 'cmd LC_RPATH' and i + 2 < len(lines):
            part = lines[i + 2].strip()
            if part.startswith('path '):
                rp = part.split('path ', 1)[1].split(' (offset', 1)[0]
                if rp not in found:
                    found.append(rp)
    return found


def is_dev_rpath(rp):
    return (
        rp.startswith(('/opt/homebrew', '/usr/local', '/Users/', '/private/'))
        or 'Cellar' in rp
        or 'Build/' in rp
        or ('..' in rp and '/opt/' in rp)
    )


def strip_dev_rpaths(binary):
    for rp in macho_rpaths(binary):
        if is_dev_rpath(rp):
            run(['/usr/bin/install_name_tool', '-delete_rpath', rp, str(binary)])


def copy_with_closure_and_relocate(bin_dir, lib_dir, binary_sources, strip_rpaths=True):
    """Copy executables into bin_dir, bundle non-system dylibs into lib_dir, and rewrite paths."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    lib_dir.mkdir(parents=True, exist_ok=True)

    copied_libs = {}  # resolved source Path -> dest Path
    queue = []
    binaries = []

    for src in binary_sources:
        src = src.resolve()
        dest = bin_dir / src.name
        shutil.copyfile(src, dest)
        dest.chmod(0o755)
        queue.append((src, dest, False))
        binaries.append(dest)

    while queue:
        orig, dest, is_dylib = queue.pop(0)
        orig_id = macho_id(orig) if is_dylib else None
        orig_rpaths = macho_rpaths(orig)
        deps = macho_dependencies(orig)

        if is_dylib and orig_id:
            run(['/usr/bin/install_name_tool', '-id', f'@loader_path/{dest.name}', str(dest)])

        for dep in deps:
            if is_dylib and orig_id and dep == orig_id:
                continue
            if dep.startswith(('/System/Library/', '/usr/lib/')):
                continue

            resolved = None
            if dep.startswith('@loader_path/'):
                cand = (orig.parent / dep[len('@loader_path/'):]).resolve()
                if cand.is_file():
                    resolved = cand
            elif dep.startswith('@rpath/'):
                rel = dep[len('@rpath/'):]
                for rp in orig_rpaths:
                    base = rp.replace('@loader_path', str(orig.parent)).replace('@executable_path', str(orig.parent))
                    cand = (Path(base) / rel).resolve()
                    if cand.is_file():
                        resolved = cand
                        break
            else:
                cand = Path(dep)
                if cand.is_file():
                    resolved = cand.resolve()

            if not resolved or not resolved.is_file():
                raise RuntimeError(f'Unresolved non-system dylib dependency {dep!r} in {orig}')

            target = lib_dir / resolved.name
            if resolved.name in copied_libs:
                if copied_libs[resolved.name] != resolved:
                    # Prefer identical symlink/hard-resolved name; if distinct path with same basename, warn unless identical bytes.
                    if copied_libs[resolved.name].read_bytes() != resolved.read_bytes():
                        raise RuntimeError(f'Conflicting dylibs named {resolved.name}: {copied_libs[resolved.name]} vs {resolved}')
            else:
                copied_libs[resolved.name] = resolved
                shutil.copyfile(resolved, target)
                target.chmod(0o755)
                queue.append((resolved, target, True))
                binaries.append(target)

            rel_ref = '@loader_path/' + os.path.relpath(target, dest.parent)
            if dep != rel_ref:
                run(['/usr/bin/install_name_tool', '-change', dep, rel_ref, str(dest)])

        # sdl2-compat (Homebrew's libSDL2-2.0.0.dylib) loads @loader_path/libSDL3.dylib
        # via dlopen() in its constructor dllinit() instead of LC_LOAD_DYLIB. Bundle
        # libSDL3.0.dylib + libSDL3.dylib symlink whenever sdl2-compat is present.
        if is_dylib and dest.name.startswith('libSDL2') and b'libSDL3.dylib' in orig.read_bytes():
            sdl3_resolved = None
            sdl3_candidates = []
            for rp in orig_rpaths:
                base = rp.replace('@loader_path', str(orig.parent)).replace('@executable_path', str(orig.parent))
                sdl3_candidates.append(Path(base) / 'libSDL3.0.dylib')
                sdl3_candidates.append(Path(base) / 'libSDL3.dylib')
            sdl3_candidates.extend([
                orig.parent / 'libSDL3.0.dylib',
                orig.parent / 'libSDL3.dylib',
                Path('/opt/homebrew/opt/sdl3/lib/libSDL3.0.dylib'),
                Path('/usr/local/opt/sdl3/lib/libSDL3.0.dylib'),
            ])
            for cand in sdl3_candidates:
                if cand.is_file():
                    sdl3_resolved = cand.resolve()
                    break
            if not sdl3_resolved:
                raise RuntimeError(f'sdl2-compat {orig} requires libSDL3.0.dylib, but it was not found')
            sdl3_target = lib_dir / sdl3_resolved.name
            if sdl3_resolved.name not in copied_libs:
                copied_libs[sdl3_resolved.name] = sdl3_resolved
                shutil.copyfile(sdl3_resolved, sdl3_target)
                sdl3_target.chmod(0o755)
                queue.append((sdl3_resolved, sdl3_target, True))
                binaries.append(sdl3_target)
            sdl3_link = lib_dir / 'libSDL3.dylib'
            if sdl3_resolved.name != 'libSDL3.dylib' and not sdl3_link.exists() and not sdl3_link.is_symlink():
                os.symlink(sdl3_resolved.name, sdl3_link)

    for binary in binaries:
        if strip_rpaths:
            strip_dev_rpaths(binary)
        # Verify zero external dev references or rpaths remain.
        for attr in ('com.apple.FinderInfo', 'com.apple.ResourceFork'):
            if subprocess.run(['/usr/bin/xattr', '-p', attr, str(binary)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
                run(['/usr/bin/xattr', '-d', attr, str(binary)])
        for dep in macho_dependencies(binary):
            if not dep.startswith(('/System/Library/', '/usr/lib/', '@loader_path/')):
                raise RuntimeError(f'Non-relocated dependency {dep!r} remains in {binary}')
        for rp in macho_rpaths(binary):
            if is_dev_rpath(rp):
                raise RuntimeError(f'Development LC_RPATH {rp!r} remains in {binary}')

    return binaries


def bundle_pc_bios(qemu_src, dest_bios):
    src_bios = qemu_src / 'pc-bios'
    if not src_bios.is_dir():
        raise RuntimeError(f'Missing QEMU pc-bios directory: {src_bios}')
    dest_bios.mkdir(parents=True, exist_ok=True)
    patterns = ('*.rom', 'bios*.bin', 'vgabios*.bin', 'kvmvapic.bin',
                'linuxboot*.bin', 'multiboot*.bin', 'pvh.bin', 'README')
    copied = 0
    for pattern in patterns:
        for item in sorted(src_bios.glob(pattern)):
            if item.is_file():
                shutil.copyfile(item, dest_bios / item.name)
                copied += 1
    if (src_bios / 'keymaps').is_dir():
        shutil.copytree(src_bios / 'keymaps', dest_bios / 'keymaps', dirs_exist_ok=True)
    if (src_bios / 'descriptors').is_dir():
        shutil.copytree(src_bios / 'descriptors', dest_bios / 'descriptors', dirs_exist_ok=True)
    for req in ('bios-256k.bin', 'vgabios-stdvga.bin', 'efi-virtio.rom', 'efi-e1000.rom'):
        if not (dest_bios / req).is_file():
            raise RuntimeError(f'Required pc-bios asset missing: {dest_bios / req}')
    print(f'Bundled {copied} pc-bios assets into {dest_bios}', flush=True)


def verify_dxvk_d3d9_dref_split(dylib_path):
    """Ensure bundled libdxvk_d3d9.0.dylib contains the Dref descriptor split patch (SRV_PS_DREF_BASE=22).

    Without dxvk-d3d9-dref-split.patch, d3d9_fixed_function_frag.spv aliases
    OpImageSampleImplicitLod and OpImageSampleDrefImplicitLod onto Binding 0,
    causing MoltenVK/SPIRV-Cross to promote fixed-function 2D textures to
    depth2d<float> (turning XP Chromium/Supermium black-and-white).
    """
    data = dylib_path.read_bytes()
    magic = struct.pack('<I', 0x07230203)
    pos = 0
    found_dref_split = False
    while True:
        idx = data.find(magic, pos)
        if idx < 0:
            break
        pos = idx + 4
        if idx % 4 != 0 or idx + 20 > len(data):
            continue
        _, _, _, bound, schema = struct.unpack_from('<5I', data, idx)
        if schema != 0 or bound == 0 or bound > 100000:
            continue
        off = idx + 20
        end = min(len(data) - 4, idx + 131072)
        has_dref_op = False
        has_binding_22 = False
        while off < end:
            word = struct.unpack_from('<I', data, off)[0]
            op = word & 0xFFFF
            wc = word >> 16
            if wc == 0 or off + wc * 4 > len(data):
                break
            if op == 71 and wc >= 4:  # OpDecorate
                _, dec, val = struct.unpack_from('<3I', data, off + 4)
                if dec == 33 and val == 22:  # Binding == SRV_PS_DREF_BASE
                    has_binding_22 = True
            elif op in (89, 90, 93, 94):  # OpImageSample[Proj]Dref*
                has_dref_op = True
            off += wc * 4
        if has_dref_op and has_binding_22:
            found_dref_split = True
            break
    if not found_dref_split:
        raise RuntimeError(
            f'Stale/unpatched {dylib_path}: embedded D3D9 fixed-function SPIR-V is missing '
            f'Dref descriptor split (Binding 22 / SRV_PS_DREF_BASE). Rebuild DXVK with '
            f'Source/patches/aero/dxvk-d3d9-dref-split.patch + dxbc-spirv-dref.patch.'
        )


def bundle_aero_runtime(aero_src, dest_aero, *, allow_missing=False):
    if not aero_src.is_dir():
        if allow_missing:
            print(f'Warning: aero-runtime directory not found, skipping DXVK/MoltenVK bundle: {aero_src}', flush=True)
            return []
        raise RuntimeError(f'aero-runtime directory not found: {aero_src}')
    src_lib = aero_src / 'lib'
    src_icd = aero_src / 'share/vulkan/icd.d/MoltenVK_icd.json'
    if not (src_lib / 'libMoltenVK.dylib').is_file() or not src_icd.is_file():
        if allow_missing:
            print(
                f'Warning: incomplete aero-runtime directory (missing libMoltenVK.dylib or MoltenVK_icd.json), skipping: {aero_src}',
                flush=True,
            )
            return []
        raise RuntimeError(f'Invalid aero-runtime directory (missing libMoltenVK.dylib or MoltenVK_icd.json): {aero_src}')

    dest_lib = dest_aero / 'lib'
    dest_icd_dir = dest_aero / 'share/vulkan/icd.d'
    dest_lib.mkdir(parents=True, exist_ok=True)
    dest_icd_dir.mkdir(parents=True, exist_ok=True)

    relocated_libs = []
    for entry in sorted(src_lib.iterdir()):
        if entry.is_symlink():
            target_name = os.readlink(entry)
            link_path = dest_lib / entry.name
            if link_path.exists() or link_path.is_symlink():
                link_path.unlink()
            os.symlink(os.path.basename(target_name), link_path)
        elif entry.is_file() and entry.suffix == '.dylib':
            dest_file = dest_lib / entry.name
            shutil.copyfile(entry, dest_file)
            dest_file.chmod(0o755)
            # Rewrite absolute Homebrew LC_ID_DYLIB (e.g. libMoltenVK.dylib / libvulkan.1.dylib)
            # to a self-contained @loader_path id and strip any dev rpaths.
            cur_id = macho_id(dest_file)
            if cur_id and not cur_id.startswith('@rpath/'):
                run(['/usr/bin/install_name_tool', '-id', f'@loader_path/{dest_file.name}', str(dest_file)])
            strip_dev_rpaths(dest_file)
            for attr in ('com.apple.FinderInfo', 'com.apple.ResourceFork'):
                if subprocess.run(['/usr/bin/xattr', '-p', attr, str(dest_file)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
                    run(['/usr/bin/xattr', '-d', attr, str(dest_file)])
            relocated_libs.append(dest_file)

    for required in ('libMoltenVK.dylib', 'libdxvk_d3d11.0.dylib', 'libdxvk_d3d9.0.dylib', 'libdxvk_dxgi.0.dylib'):
        if not (dest_lib / required).is_file():
            if allow_missing and required != 'libMoltenVK.dylib':
                print(f'Warning: aero-runtime missing optional/unbuilt dylib {required}; SVGA3D DXVK may be degraded', flush=True)
                continue
            raise RuntimeError(f'Missing required aero-runtime dylib: {dest_lib / required}')

    d3d9_dylib = dest_lib / 'libdxvk_d3d9.0.dylib'
    if d3d9_dylib.is_file():
        verify_dxvk_d3d9_dref_split(d3d9_dylib)

    # Ensure MoltenVK_icd.json resolves libMoltenVK.dylib relative to itself.
    icd_text = src_icd.read_text()
    icd_dest = dest_icd_dir / 'MoltenVK_icd.json'
    icd_dest.write_text(re.sub(
        r'"library_path"\s*:\s*"[^"]*"',
        '"library_path": "../../../lib/libMoltenVK.dylib"',
        icd_text,
    ))
    return relocated_libs



def build_hybrid_engine(source, engine_output, skip=False):
    package = engine_output / 'Package'
    lib_engine = package / '.build/release/libEngine.a'
    if skip and lib_engine.is_file():
        print(f'Reusing HybridEngine at {package}', flush=True)
        return package
    run(['/bin/zsh', str(source / 'scripts/build-hybrid-engine'), str(engine_output)])
    if not lib_engine.is_file():
        raise RuntimeError(f'HybridEngine build succeeded without producing {lib_engine}')
    return package


def configure_and_build_qemu(qemu_src, qemu_build, engine_package, jobs, *, reconfigure=False, skip=False):
    q_bin = qemu_build / 'qemu-system-x86_64'
    q_img = qemu_build / 'qemu-img'
    if skip and q_bin.is_file() and q_img.is_file() and (qemu_build / 'qemu-nbd').is_file():
        print(f'Reusing QEMU binaries at {qemu_build}', flush=True)
        return q_bin, q_img

    qemu_build.mkdir(parents=True, exist_ok=True)
    need_configure = reconfigure or not (qemu_build / 'build.ninja').is_file()
    if not need_configure and (qemu_build / 'config.status').is_file():
        cfg = (qemu_build / 'config.status').read_text(errors='ignore')
        expected_tokens = [
            '--disable-cocoa',
            '--disable-sdl',
            '--enable-slirp',
            '--enable-tools',
            '-Dvmsvga3d=enabled',
            '-Dvmport_ext=enabled',
            f'-Dhvdbt_engine={engine_package}',
        ]
        if any(tok not in cfg for tok in expected_tokens):
            need_configure = True

    env = dict(os.environ, MACOSX_DEPLOYMENT_TARGET='11.0')
    env['PATH'] = str(Path(sys.executable).parent) + os.pathsep + env.get('PATH', '')

    if need_configure:
        # Remove partial meson-private state when reconfiguring flags cleanly.
        for stale in ('meson-private', 'config-host.h', 'build.ninja'):
            p = qemu_build / stale
            if p.is_dir():
                shutil.rmtree(p)
            elif p.is_file():
                p.unlink()
        cmd = [
            str(qemu_src / 'configure'),
            '--target-list=x86_64-softmmu',
            '--enable-tcg',
            '--disable-hvf',
            '--disable-cocoa',
            '--disable-sdl',
            '--enable-pixman',
            '--enable-slirp',
            '--enable-tools',
            '--disable-pvg',
            '--disable-docs',
            '--disable-guest-agent',
            '--disable-werror',
            '--disable-rust',
            '--disable-plugins',
            '--extra-cflags=-mmacosx-version-min=11.0',
            '--extra-objcflags=-mmacosx-version-min=11.0',
            '--extra-ldflags=-mmacosx-version-min=11.0',
            '-Dvmsvga3d=enabled',
            '-Dvmport_ext=enabled',
            f'-Dhvdbt_engine={engine_package}',
            '--python=' + sys.executable,
        ]
        run(cmd, cwd=qemu_build, env=env)

    run(['ninja', '-C', str(qemu_build), '-j', str(jobs), 'qemu-system-x86_64', 'qemu-img', 'qemu-nbd'], env=env)

    forbidden = ('AppKit.framework', 'Cocoa.framework', 'OpenGL.framework',
                 'ApplicationServices.framework', 'CoreGraphics.framework', 'libSDL2')
    linked = '\n'.join(macho_dependencies(q_bin))
    for bad in forbidden:
        if bad in linked:
            raise RuntimeError(f'minimal qemu-system-x86_64 unexpectedly links {bad}')
    return q_bin, q_img


def resolve_git_version(repo):
    """Return (short_sha, utc_build_version) derived deterministically from git HEAD."""
    try:
        sha = subprocess.check_output(
            ['git', '-c', 'safe.directory=*', '-C', str(repo), 'rev-parse', '--short=8', 'HEAD'],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        ts = subprocess.check_output(
            ['git', '-c', 'safe.directory=*', '-C', str(repo), 'show', '-s', '--format=%ct', 'HEAD'],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        build = datetime.fromtimestamp(int(ts), timezone.utc).strftime('%Y%m%d.%H%M')
        if sha:
            return sha, build
    except Exception:
        pass
    return 'git', '1'


def build_release_app(source, derived_data, *, marketing_version, build_version, skip=False):
    app = derived_data / 'Build/Products/Release/ChimeraVM.app'
    if skip and (app / 'Contents/MacOS/ChimeraVM').is_file():
        print(f'Reusing Release AppKit build at {app}', flush=True)
        return app
    cmd = [
        'xcodebuild',
        '-project', str(source / 'VirtualIntelMac.xcodeproj'),
        '-scheme', 'ChimeraVM',
        '-configuration', 'Release',
        '-arch', 'arm64',
        'ONLY_ACTIVE_ARCH=YES',
        '-derivedDataPath', str(derived_data),
        'CODE_SIGNING_ALLOWED=NO',
        'MACOSX_DEPLOYMENT_TARGET=11.0',
        '__DIAGNOSE_INVALID_DEPLOYMENT_TARGET_AS_ERROR=NO',
        f'MARKETING_VERSION={marketing_version}',
        f'CURRENT_PROJECT_VERSION={build_version}',
        'build',
    ]
    run(cmd, cwd=source)
    if not (app / 'Contents/MacOS/ChimeraVM').is_file():
        raise RuntimeError(f'Expected built app missing: {app}')
    return app


def find_entitlements(source, qemu_src, explicit):
    candidates = [
        explicit,
        qemu_src / 'accel/hvf/entitlements.plist',
        source / 'HybridHypervisor/Engine.entitlements',
    ]
    for cand in candidates:
        if cand and cand.is_file():
            return cand.resolve()
    raise RuntimeError('No entitlements.plist containing com.apple.security.hypervisor found')


def find_ovmf(source, explicit):
    candidates = [
        explicit,
        source / 'prebuilt/firmware/OVMF_CODE.fd',
    ]
    for cand in candidates:
        if cand and cand.is_file():
            return cand.resolve()
    raise RuntimeError('OVMF_CODE.fd not found; supply --ovmf PATH')


def find_xp_vmware_tools_iso(explicit):
    candidates = [
        explicit,
        Path(os.environ['VIM_XP_VMWARE_TOOLS_ISO']) if os.environ.get('VIM_XP_VMWARE_TOOLS_ISO') else None,
        Path.home() / 'Downloads/VMware-Tools-XP-winPreVista.iso',
    ]
    for cand in candidates:
        if cand and cand.is_file():
            return cand.resolve()
    return None


def bundle_gpu_runtime(gpu_src: Path | None, runtime_dir: Path):
    """Bundle VirtIO-GPU / Neptune runtime dylibs (libd3dmetal-native, libdxmt-native, KosmicKrisp, ANGLE)
    and libexec helpers (virgl_render_server, swtpm) into Runtime/{lib,libexec}."""
    if not gpu_src or not gpu_src.is_dir():
        return []

    dest_lib = runtime_dir / 'lib'
    dest_libexec = runtime_dir / 'libexec'
    dest_lib.mkdir(parents=True, exist_ok=True)
    dest_libexec.mkdir(parents=True, exist_ok=True)

    extra_binaries = []
    src_lib = gpu_src / 'lib'
    angle_lib = gpu_src / 'ANGLE.xcarchive/Products/usr/local/lib'
    for lib_root in (src_lib, angle_lib):
        if not lib_root.is_dir():
            continue
        for entry in sorted(lib_root.iterdir()):
            if entry.is_symlink():
                if entry.suffix != '.dylib':
                    continue
                target_name = os.path.basename(os.readlink(entry))
                if not target_name.endswith('.dylib'):
                    continue
                link_path = dest_lib / entry.name
                if target_name == entry.name:
                    resolved = entry.resolve()
                    if resolved.is_file() and resolved.suffix == '.dylib' and not link_path.exists() and not link_path.is_symlink():
                        shutil.copyfile(resolved, link_path)
                        link_path.chmod(0o755)
                elif not link_path.exists() and not link_path.is_symlink():
                    os.symlink(target_name, link_path)
            elif entry.is_file() and entry.suffix == '.dylib':
                dest_file = dest_lib / entry.name
                if dest_file.is_file():
                    continue
                shutil.copyfile(entry, dest_file)
                dest_file.chmod(0o755)
                cur_id = macho_id(dest_file)
                if cur_id and not cur_id.startswith('@loader_path/'):
                    run(['/usr/bin/install_name_tool', '-id', f'@loader_path/{dest_file.name}', str(dest_file)])
                for dep in macho_dependencies(dest_file):
                    if dep == cur_id or dep.startswith(('/System/Library/', '/usr/lib/', '@loader_path/')):
                        continue
                    dep_name = os.path.basename(dep)
                    if (dest_lib / dep_name).is_file() or (src_lib / dep_name).is_file():
                        run(['/usr/bin/install_name_tool', '-change', dep, f'@loader_path/{dep_name}', str(dest_file)])
                strip_dev_rpaths(dest_file)
                for attr in ('com.apple.FinderInfo', 'com.apple.ResourceFork'):
                    if subprocess.run(['/usr/bin/xattr', '-p', attr, str(dest_file)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
                        run(['/usr/bin/xattr', '-d', attr, str(dest_file)])
                extra_binaries.append(dest_file)

    src_libexec = gpu_src / 'libexec'
    if src_libexec.is_dir():
        for entry in sorted(src_libexec.iterdir()):
            if not entry.is_file() or entry.name.startswith('.'):
                continue
            dest_file = dest_libexec / entry.name
            shutil.copyfile(entry, dest_file)
            dest_file.chmod(0o755)
            for dep in macho_dependencies(dest_file):
                if dep.startswith(('/System/Library/', '/usr/lib/', '@loader_path/')):
                    continue
                dep_name = os.path.basename(dep)
                if (dest_lib / dep_name).is_file():
                    run(['/usr/bin/install_name_tool', '-change', dep, f'@loader_path/../lib/{dep_name}', str(dest_file)])
            strip_dev_rpaths(dest_file)
            for attr in ('com.apple.FinderInfo', 'com.apple.ResourceFork'):
                if subprocess.run(['/usr/bin/xattr', '-p', attr, str(dest_file)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
                    run(['/usr/bin/xattr', '-d', attr, str(dest_file)])
            extra_binaries.append(dest_file)

    for link_name, target_name in (
        ('libSDL3.dylib', 'libSDL3.0.dylib'),
        ('libepoxy.dylib', 'libepoxy.0.dylib'),
        ('libvirglrenderer.dylib', 'libvirglrenderer.1.dylib'),
    ):
        link_path = dest_lib / link_name
        if (dest_lib / target_name).is_file() and not link_path.exists() and not link_path.is_symlink():
            os.symlink(target_name, link_path)

    print(f'Bundled {len(extra_binaries)} GPU runtime binaries from {gpu_src}', flush=True)
    return extra_binaries


def bundle_viogpu_drivers(drivers_src: Path, dest_root: Path):
    """Copy VirtIO GPU 3D Windows driver packages (win2022-pkg / win7-pkg) into Runtime/Drivers/viogpu3d."""
    if not drivers_src or not drivers_src.is_dir():
        return []
    copied = []
    for pkg in ('win2022-pkg', 'win7-pkg'):
        src = drivers_src / pkg
        if not (src / 'viogpu3d.inf').is_file():
            continue
        dst = dest_root / pkg
        if dst.exists():
            shutil.rmtree(dst)
        dst.mkdir(parents=True, exist_ok=True)
        for entry in sorted(src.iterdir()):
            if entry.name.startswith('.') or not entry.is_file():
                continue
            shutil.copy2(entry, dst / entry.name)
        copied.append(pkg)
        print(f'Bundled VirtIO GPU 3D driver package: {src} -> {dst}', flush=True)
    return copied


def stage_and_sign_bundle(
    *,
    source,
    built_app,
    output_app,
    qemu_src,
    q_bin,
    q_img,
    deploy,
    ovmf_code,
    aero_src,
    entitlements,
    identity,
    marketing_version,
    build_version,
    auto_open_vm=None,
    xp_tools_iso=None,
    viogpu_drivers_src=None,
    gpu_runtime_src=None,
    allow_missing_aero=False,
):
    output_app.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='vim-win-appkit-', dir=str(output_app.parent)) as tmp_dir:
        staged = Path(tmp_dir) / output_app.name
        shutil.copytree(built_app, staged, symlinks=True)

        runtime = staged / 'Contents/Resources/Runtime'
        if runtime.exists():
            shutil.rmtree(runtime)
        runtime.mkdir(parents=True)

        # 1. Copy & relocate QEMU + transitive dylibs, stripping dev rpaths.
        relocated = copy_with_closure_and_relocate(
            runtime / 'bin',
            runtime / 'lib',
            [q_bin, q_img, q_img.with_name('qemu-nbd'), deploy / 'vim-deploy'],
            strip_rpaths=True,
        )

        # 2. Bundle x86 pc-bios & UEFI OVMF_CODE.fd.
        bundle_pc_bios(qemu_src, runtime / 'pc-bios')
        fw_dir = runtime / 'Firmware'
        fw_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ovmf_code, fw_dir / 'OVMF_CODE.fd')
        for name in ('OVMF_IA32_CODE.fd', 'OVMF_IA32_VARS.fd'):
            prebuilt_ia32 = source / 'prebuilt/firmware' / name
            shutil.copyfile(prebuilt_ia32 if prebuilt_ia32.is_file() else deploy / name, fw_dir / name)
        shutil.copytree(deploy / 'licenses', runtime / 'DeploymentLicenses')

        # 3. Bundle aero-runtime (DXVK / MoltenVK / ICD JSON).
        aero_dylibs = bundle_aero_runtime(
            aero_src,
            runtime / 'aero-runtime',
            allow_missing=allow_missing_aero,
        )

        # 3b. Bundle VirtIO-GPU / Neptune runtime (libd3dmetal-native, libdxmt-native, KosmicKrisp, ANGLE, virgl_render_server, swtpm).
        gpu_binaries = bundle_gpu_runtime(gpu_runtime_src, runtime)

        # 3c. Optionally bundle Windows XP VMware Tools ISO if present on build host or existing output bundle.
        existing_xp_iso = output_app / 'Contents/Resources/Runtime/GuestTools/VMware-Tools-XP-winPreVista.iso'
        resolved_xp_iso = xp_tools_iso if (xp_tools_iso and xp_tools_iso.is_file()) else (existing_xp_iso if existing_xp_iso.is_file() else None)
        if resolved_xp_iso and resolved_xp_iso.is_file():
            guest_tools_dir = runtime / 'GuestTools'
            guest_tools_dir.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(resolved_xp_iso, guest_tools_dir / 'VMware-Tools-XP-winPreVista.iso')
            print(f'Bundled Windows XP VMware Tools ISO: {resolved_xp_iso}', flush=True)

        # 3d. Bundle VirtIO GPU 3D Windows driver packages (skipping macOS codesign on PE binaries).
        bundle_viogpu_drivers(
            viogpu_drivers_src or (source / 'drivers/viogpu3d'),
            runtime / 'Drivers/viogpu3d',
        )


        # 4. Stamp deterministic git version and optional VIMAutoOpenMachine into Info.plist.
        info_path = staged / 'Contents/Info.plist'
        orig = info_path.read_bytes()
        info = plistlib.loads(orig)
        info['CFBundleShortVersionString'] = marketing_version
        info['CFBundleVersion'] = build_version
        if auto_open_vm:
            info['VIMAutoOpenMachine'] = auto_open_vm
        fmt = plistlib.FMT_BINARY if orig.startswith(b'bplist') else plistlib.FMT_XML
        info_path.write_bytes(plistlib.dumps(info, sort_keys=False, fmt=fmt))

        # 5. Bottom-up codesigning with Hypervisor entitlement on qemu-system-x86_64 and app bundle.
        for item in sorted(set(relocated + aero_dylibs + gpu_binaries)):
            if item.parent == runtime / 'bin':
                continue
            run(['/usr/bin/codesign', '--force', '--sign', identity, str(item)])

        for tool in ('qemu-img', 'qemu-nbd', 'vim-deploy'):
            run(['/usr/bin/codesign', '--force', '--sign', identity, str(runtime / 'bin' / tool)])
        run([
            '/usr/bin/codesign', '--force', '--sign', identity,
            '--entitlements', str(entitlements),
            str(runtime / 'bin/qemu-system-x86_64'),
        ])
        strip_dev_rpaths(staged / 'Contents/MacOS/ChimeraVM')
        run(['/usr/bin/codesign', '--force', '--sign', identity, str(staged)])
        run(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(staged)])

        # 6. Smoke-test bundled QEMU in a clean environment (catches dlopen constructor
        #    failures such as sdl2-compat missing @loader_path/libSDL3.dylib).
        clean_env = {k: v for k, v in os.environ.items() if not k.startswith('DYLD_')}
        smoke = subprocess.run(
            [str(runtime / 'bin/qemu-system-x86_64'), '--version'],
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if smoke.returncode != 0:
            raise RuntimeError(
                f'Bundled qemu-system-x86_64 --version failed (rc={smoke.returncode}): '
                f'{smoke.stderr.strip() or smoke.stdout.strip()}'
            )

        if output_app.exists() or output_app.is_symlink():
            shutil.rmtree(output_app)
        staged.replace(output_app)


def main():
    ensure_python_312()
    source = Path(__file__).resolve().parents[1]

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qemu', type=Path, default=source / 'vendor/qemu')
    parser.add_argument('--aero-runtime', type=Path, default=Path('/Users/admin/.gemini/antigravity/scratch/aero-runtime'))
    parser.add_argument('--ovmf', type=Path, default=None)
    parser.add_argument('--xp-vmware-tools-iso', type=Path, default=None)
    parser.add_argument('--viogpu-drivers', type=Path, default=None,
                        help='Directory containing viogpu3d win2022-pkg / win7-pkg driver packages')
    parser.add_argument('--gpu-runtime', type=Path, default=None,
                        help='Directory containing Neptune/VirtIO-GPU runtime (libd3dmetal-native, libdxmt-native, virgl_render_server)')
    parser.add_argument('--entitlements', type=Path, default=None)
    parser.add_argument('--build-root', type=Path, default=source / 'Build')
    parser.add_argument('--engine-output', type=Path, default=None)
    parser.add_argument('--qemu-build', type=Path, default=None)
    parser.add_argument('--deploy-build', type=Path, default=None)
    parser.add_argument('--derived-data', type=Path, default=None)
    parser.add_argument('--output', type=Path, default=source / 'Build/WinAppKit/ChimeraVM.app')
    parser.add_argument('--jobs', type=int, default=min(os.cpu_count() or 8, 8))
    parser.add_argument('--codesign-identity', default=os.environ.get('VIM_CODESIGN_IDENTITY', '-'))
    parser.add_argument('--auto-open-vm', default=None, help='Optional VIMAutoOpenMachine name or .vim path embedded in Info.plist')
    parser.add_argument('--reconfigure', action='store_true')
    parser.add_argument('--skip-hvdbt', action='store_true')
    parser.add_argument('--skip-qemu', action='store_true')
    parser.add_argument('--skip-xcode', action='store_true')
    parser.add_argument('--allow-missing-aero-runtime', action='store_true',
                        help='Skip or degrade gracefully if DXVK/MoltenVK aero-runtime is absent on host')
    args = parser.parse_args()

    build_root = args.build_root.resolve()
    engine_output = (args.engine_output or (build_root / 'HybridEngine')).resolve()
    qemu_build = (args.qemu_build or (build_root / 'qemu-win-appkit')).resolve()
    derived_data = (args.derived_data or (build_root / 'DerivedDataAppKit')).resolve()
    output_app = args.output.resolve()
    qemu_src = args.qemu.resolve()
    aero_src = args.aero_runtime.resolve()

    if output_app.suffix != '.app':
        parser.error('--output must end in .app')

    entitlements = find_entitlements(source, qemu_src, args.entitlements)
    ovmf_code = find_ovmf(source, args.ovmf)
    xp_tools_iso = find_xp_vmware_tools_iso(args.xp_vmware_tools_iso)

    marketing_version, build_version = resolve_git_version(source.parent)
    print(f'App version from git: {marketing_version} ({build_version})', flush=True)

    gpu_runtime_src = args.gpu_runtime.resolve() if args.gpu_runtime else None
    if args.gpu_runtime and not gpu_runtime_src.is_dir():
        parser.error(f'--gpu-runtime directory does not exist: {gpu_runtime_src}')
    if gpu_runtime_src is None:
        for cand in (source.parent / 'build-out/gpu-arm64', source / 'Build/GPU-arm64'):
            if cand.is_dir():
                gpu_runtime_src = cand.resolve()
                break

    engine_package = build_hybrid_engine(source, engine_output, skip=args.skip_hvdbt)
    q_bin, q_img = configure_and_build_qemu(
        qemu_src, qemu_build, engine_package, args.jobs,
        reconfigure=args.reconfigure, skip=args.skip_qemu,
    )
    deploy = (args.deploy_build or (build_root / 'ntdeploy')).resolve()
    run(['/bin/bash', str(source / 'tools/ntdeploy/build.sh'), str(deploy)])
    built_app = build_release_app(
        source, derived_data,
        marketing_version=marketing_version, build_version=build_version,
        skip=args.skip_xcode,
    )

    stage_and_sign_bundle(
        source=source,
        built_app=built_app,
        output_app=output_app,
        qemu_src=qemu_src,
        q_bin=q_bin,
        q_img=q_img,
        deploy=deploy,
        ovmf_code=ovmf_code,
        aero_src=aero_src,
        entitlements=entitlements,
        identity=args.codesign_identity,
        marketing_version=marketing_version,
        build_version=build_version,
        auto_open_vm=args.auto_open_vm,
        xp_tools_iso=xp_tools_iso,
        viogpu_drivers_src=args.viogpu_drivers.resolve() if args.viogpu_drivers else (source / 'drivers/viogpu3d'),
        gpu_runtime_src=gpu_runtime_src,
        allow_missing_aero=args.allow_missing_aero_runtime,
    )
    print(f'Built and signed Windows AppKit bundle: {output_app}', flush=True)


if __name__ == '__main__':
    main()
