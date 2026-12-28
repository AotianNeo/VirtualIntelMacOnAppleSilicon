#!/usr/bin/env python3
"""Package self-contained Virtual Aero Glass Runtime (QEMU, Neptune/DXMT/D3DMetal-native/ANGLE, Guest Tools ISO) into an .app."""
import argparse
from collections import deque
import hashlib
import json
import os
from pathlib import Path
import plistlib
import runpy
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_signing
import build_usb_deps
from build_usb_deps import is_system_dep, otool_deps, otool_rpaths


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


def copy_pc_bios(qemu_build: Path, qemu_src: Path, prebuilt_fw: Path, dst_bios: Path) -> None:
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
    # Bundle prebuilt unbranded x64 OVMF firmware (BSD-2-Clause-Patent EDK II)
    # so standalone .app bundles boot UEFI/GPT Windows x64 VMs out of the box.
    # Fail closed if firmware is missing, wrong total flash size, or fails receipt digest.
    receipt_hashes: dict[str, str] = {}
    receipt_path = prebuilt_fw / 'BuildReceipt.plist'
    if receipt_path.is_file():
        with receipt_path.open('rb') as rf:
            receipt = plistlib.load(rf)
        if isinstance(receipt.get('Hashes'), dict):
            receipt_hashes = {str(k): str(v) for k, v in receipt['Hashes'].items()}
    total_fw_bytes = 0
    for fw_name in ('OVMF_CODE.fd', 'OVMF_VARS.fd'):
        fw_src = prebuilt_fw / fw_name
        if not fw_src.is_file():
            raise FileNotFoundError(f'Missing required prebuilt OVMF firmware: {fw_src}')
        fw_bytes = fw_src.read_bytes()
        expected_sha = receipt_hashes.get(fw_name)
        if expected_sha:
            actual_sha = hashlib.sha256(fw_bytes).hexdigest()
            if actual_sha != expected_sha:
                raise RuntimeError(
                    f'OVMF firmware SHA-256 mismatch for {fw_src}: expected {expected_sha}, got {actual_sha}'
                )
        total_fw_bytes += len(fw_bytes)
        shutil.copy2(fw_src, dst_bios / fw_name)
    if total_fw_bytes != 4 * 1024 * 1024:
        raise RuntimeError(
            f'OVMF_CODE.fd + OVMF_VARS.fd size must equal 4 MiB (4194304 bytes), got {total_fw_bytes}'
        )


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
    # Hard license boundary: Apple's proprietary D3DMetal.framework and shader compiler
    # dylibs are user-supplied at runtime and must never be redistributed inside the .app.
    forbidden_apple_names = {
        'd3dmetal.framework',
        'd3dmetal',
        'libmetalirconverter.dylib',
        'libdxcompiler.dylib',
        'libdxilconv.dylib',
        'libdxccontainer.dylib',
    }
    forbidden_apple_deps = (
        'D3DMetal.framework',
        'libmetalirconverter.dylib',
        'libdxcompiler.dylib',
        'libdxilconv.dylib',
        'libdxccontainer.dylib',
    )
    # macOS 26+ policy: bundle KosmicKrisp Vulkan ICD only; never bundle MoltenVK.
    forbidden_vulkan_names = {
        'libmoltenvk.dylib',
        'moltenvk.framework',
        'moltenvk',
    }
    forbidden_vulkan_deps = (
        'MoltenVK.framework',
        'libMoltenVK.dylib',
    )
    magics = {bytes.fromhex(magic) for magic in (
        'cafebabe', 'cafebabf', 'feedface', 'feedfacf', 'bebafeca', 'bfbafeca', 'cefaedfe', 'cffaedfe'
    )}
    for path in sorted(app.rglob('*')):
        if path.name.lower() in forbidden_apple_names:
            raise RuntimeError(f'Forbidden Apple proprietary D3DMetal file inside app bundle: {path}')
        if path.name.lower() in forbidden_vulkan_names:
            raise RuntimeError(f'Forbidden MoltenVK file inside app bundle (KosmicKrisp-only policy): {path}')
        if not path.is_file() or path.is_symlink():
            continue
        with path.open('rb') as f:
            if f.read(4) not in magics:
                continue
        build_usb_deps.reject_dynamic_usb(path, path.name)
        for dep in otool_deps(path):
            build_usb_deps.reject_dynamic_usb(path, dep)
            if any(bad in dep for bad in forbidden):
                raise RuntimeError(f'Unrelocated external dependency in {path}: {dep}')
            if any(bad in dep for bad in forbidden_apple_deps):
                raise RuntimeError(f'Forbidden Apple D3DMetal dependency linked in {path}: {dep}')
            if any(bad in dep for bad in forbidden_vulkan_deps):
                raise RuntimeError(f'Forbidden MoltenVK dependency linked in {path}: {dep}')
        for rp in otool_rpaths(path):
            if any(bad in rp for bad in forbidden):
                raise RuntimeError(f'External LC_RPATH in {path}: {rp}')
    qemu_bin = app / 'Contents/Resources/Runtime/bin/qemu-system-x86_64'
    if qemu_bin.is_file():
        build_usb_deps.verify_qemu_linkage(qemu_bin, bundle=app)


USB_HELPER_LABELS = (
    'com.aotianneo.chimeravm.usb-helper',
    'com.hongyus.virtualaeroglass.usb-helper',
    'com.mac.virtualintelmac.usb-helper',
)


def strip_inherited_usb_helper(app: Path) -> None:
    """Remove any inherited SMJobBless USB helper binary and metadata before applying policy."""
    launch_services = app / 'Contents/Library/LaunchServices'
    for label in USB_HELPER_LABELS:
        helper_bin = launch_services / label
        if helper_bin.is_symlink() or helper_bin.is_file():
            helper_bin.unlink()
        elif helper_bin.is_dir():
            shutil.rmtree(helper_bin)
    if launch_services.is_dir():
        try:
            next(launch_services.iterdir())
        except StopIteration:
            launch_services.rmdir()

    info_path = app / 'Contents/Info.plist'
    if info_path.is_file():
        info = plistlib.loads(info_path.read_bytes())
        changed = False
        privileged = info.get('SMPrivilegedExecutables')
        if isinstance(privileged, dict):
            for label in USB_HELPER_LABELS:
                if label in privileged:
                    privileged.pop(label, None)
                    changed = True
            if not privileged and 'SMPrivilegedExecutables' in info:
                info.pop('SMPrivilegedExecutables', None)
                changed = True
        if 'VIMUSBHelperSourceHash' in info:
            info.pop('VIMUSBHelperSourceHash', None)
            changed = True
        if changed:
            info_path.write_bytes(plistlib.dumps(info))

    receipt_path = app / 'Contents/Resources/Runtime/Packaging.plist'
    if receipt_path.is_file():
        receipt = plistlib.loads(receipt_path.read_bytes())
        if 'USBHelper' in receipt:
            receipt.pop('USBHelper', None)
            receipt_path.write_bytes(plistlib.dumps(receipt))


def smoke_check_runtime(app: Path) -> None:
    """Verify packaged QEMU tools execute in a clean environment with usb-redir support."""
    rt_bin = app / 'Contents/Resources/Runtime/bin'
    clean_env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': os.environ.get('HOME', '/tmp')}
    for smoke_bin in (rt_bin / 'qemu-system-x86_64', rt_bin / 'qemu-img'):
        res = subprocess.run([str(smoke_bin), '--version'], env=clean_env, capture_output=True, text=True)
        if res.returncode != 0:
            sys.stderr.write(res.stdout)
            sys.stderr.write(res.stderr)
            raise RuntimeError(f'Clean-environment smoke check failed for {smoke_bin} (rc={res.returncode})')
    usb_help = subprocess.run([str(rt_bin / 'qemu-system-x86_64'), '-device', 'usb-redir,help'],
                              env=clean_env, capture_output=True, text=True)
    if usb_help.returncode != 0:
        sys.stderr.write(usb_help.stdout)
        sys.stderr.write(usb_help.stderr)
        raise RuntimeError(f'Packaged qemu-system-x86_64 lacks usb-redir support (rc={usb_help.returncode})')


def extract_guest_tools_metadata_from_iso(iso_path: Path, out_json: Path) -> None:
    sibling = iso_path.with_suffix('.version.json')
    if sibling.is_file() and sibling.stat().st_mtime >= iso_path.stat().st_mtime:
        shutil.copy2(sibling, out_json)
        return
    res = subprocess.run(
        ['hdiutil', 'attach', '-nobrowse', '-readonly', '-plist', str(iso_path)],
        capture_output=True,
        check=True,
    )
    mount_point: Path | None = None
    dev_entry: str | None = None
    try:
        plist = plistlib.loads(res.stdout)
        for ent in plist.get('system-entities', []):
            if not dev_entry and ent.get('dev-entry'):
                dev_entry = str(ent['dev-entry'])
            if ent.get('mount-point'):
                mount_point = Path(ent['mount-point'])
                break
        if not mount_point or not (mount_point / 'VERSION.txt').is_file():
            raise RuntimeError(
                f'Guest Tools ISO lacks VERSION.txt metadata at root: {iso_path}'
            )
        kv: dict[str, str] = {}
        for line in (mount_point / 'VERSION.txt').read_text(encoding='utf-8', errors='replace').splitlines():
            if '=' in line:
                k, v = line.split('=', 1)
                kv[k.strip()] = v.strip()
        dv = kv.get('DriverVer', '')
        dotted = dv.split(',', 1)[1].strip() if ',' in dv else dv
        bundle_ver = kv.get('RootCertBundleVersion', '')
        if not bundle_ver and (mount_point / 'certs/BUNDLE_VERSION.txt').is_file():
            bundle_ver = (mount_point / 'certs/BUNDLE_VERSION.txt').read_text(encoding='utf-8', errors='replace').strip()
        meta: dict[str, object] = {
            'product': kv.get('Product', 'Virtual Aero Glass Guest Tools'),
            'driver_package': kv.get('DriverPackage', ''),
            'driver_ver': dv,
            'driver_version': dotted,
            'agent_version': kv.get('AgentVersion', '1.0'),
            'root_cert_count': int(kv['RootCertCount']) if kv.get('RootCertCount', '').isdigit() else 0,
            'root_cert_bundle_version': bundle_ver,
        }
        if kv.get('DriverCertMode'):
            meta['driver_cert_mode'] = kv['DriverCertMode']
        if kv.get('DriverCertThumbprint'):
            meta['driver_cert_thumbprint'] = kv['DriverCertThumbprint']
        out_json.write_text(
            json.dumps(meta, indent=2) + '\n',
            encoding='utf-8',
        )
    finally:
        detach_target = dev_entry or (str(mount_point) if mount_point else '')
        if detach_target:
            subprocess.run(['hdiutil', 'detach', '-quiet', detach_target], check=False)


def main() -> int:
    source = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', type=Path, required=True, help='Input built .app bundle')
    parser.add_argument('--output', type=Path, required=True, help='Destination packaged .app bundle')
    parser.add_argument('--qemu-build', type=Path, default=source / 'Build/QEMU-arm64')
    parser.add_argument('--qemu-src', type=Path, default=source / 'vendor/qemu')
    parser.add_argument('--gpu-build', type=Path, default=source / 'Build/GPU-arm64')
    parser.add_argument('--usb-deps', type=Path, default=source / 'Build/USBDeps-arm64',
                        help='Static arm64 libusb/usbredir dependency prefix for USBHelper')
    parser.add_argument('--usb-helper', choices=('auto', 'require', 'skip'), default='auto',
                        help='Embed SMJobBless USBHelper (auto: embed whenever signing identity is persistent)')
    parser.add_argument('--guest-tools-iso', type=Path, help='Existing VirtualAeroGlassTools.iso path')
    parser.add_argument('--tools-version-json', type=Path, help='Existing GuestToolsVersion.json path')
    parser.add_argument('--build-manifest', type=Path, help='build-manifest.json from build-win7-drivers.ps1 for multi-OS ISO build')
    parser.add_argument('--win7-drivers', type=Path, help='Signed Win7 pkgNNNNN directory for ISO build')
    parser.add_argument('--win7-agent', type=Path, help='vag-agent.exe path for ISO build')
    parser.add_argument('--win7-setup', type=Path, help='Setup.exe path for ISO build')
    parser.add_argument('--without-guest-tools', action='store_true')
    parser.add_argument('--signing-identity', default=os.environ.get('VIM_CODESIGN_IDENTITY', '-'))
    args = parser.parse_args()

    cert_info = build_signing.resolve_certificate(source, args.signing_identity)
    identity = cert_info.fingerprint
    embed_usb_helper = build_signing.should_embed_usb_helper(identity, args.usb_helper)
    usb_deps_root = args.usb_deps.resolve()
    in_app = args.app.resolve()
    out_app = args.output.resolve()
    qemu_build = args.qemu_build.resolve()
    qemu_src = args.qemu_src.resolve()
    gpu_build = args.gpu_build.resolve()

    if out_app.exists():
        shutil.rmtree(out_app)
    out_app.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(['/usr/bin/ditto', str(in_app), str(out_app)], check=True)
    strip_inherited_usb_helper(out_app)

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

    # Copy QEMU BIOS/ROMs + prebuilt OVMF x64 firmware
    copy_pc_bios(qemu_build, qemu_src, source / 'prebuilt/firmware', rt_bios)

    # Copy Neptune/virgl/DXMT/D3DMetal-native/ANGLE host graphics runtime
    # (MIT-licensed shims only; never bundle Apple's proprietary D3DMetal.framework).
    render_server = gpu_build / 'libexec/virgl_render_server'
    if not render_server.is_file():
        raise FileNotFoundError(f'Missing virgl_render_server: {render_server}')
    shutil.copy2(render_server, rt_libexec / 'virgl_render_server')

    # Copy out-of-process BSD-3-Clause swtpm vTPM 2.0 daemon (statically linking libtpms).
    swtpm_bin = gpu_build / 'libexec/swtpm'
    if not swtpm_bin.is_file():
        raise FileNotFoundError(
            f'Missing swtpm binary: {swtpm_bin}. Build via: python3 Source/scripts/build-host-runtime.py --component vtpm'
        )
    shutil.copy2(swtpm_bin, rt_libexec / 'swtpm')

    angle_lib = gpu_build / 'ANGLE.xcarchive/Products/usr/local/lib'
    gpu_libs = [
        gpu_build / 'lib/libvirglrenderer.1.dylib',
        gpu_build / 'lib/libdxmt-native.dylib',
        gpu_build / 'lib/libd3dmetal-native.dylib',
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

    kosmickrisp_lib = gpu_build / 'lib/libvulkan_kosmickrisp.dylib'
    if kosmickrisp_lib.is_file():
        dst = rt_lib / kosmickrisp_lib.name
        shutil.copy2(kosmickrisp_lib.resolve(), dst)
        copied_libs[kosmickrisp_lib.name] = dst
        queue.append(dst)
        mesa_license = source / 'vendor/licenses/Mesa-LICENSE.txt'
        if not mesa_license.is_file():
            raise FileNotFoundError(f'Missing Mesa license notice required for KosmicKrisp bundling: {mesa_license}')
        rt_licenses = runtime / 'licenses'
        rt_licenses.mkdir(parents=True, exist_ok=True)
        shutil.copy2(mesa_license, rt_licenses / 'Mesa-LICENSE.txt')
    else:
        print(
            f'Note: {kosmickrisp_lib} not present; packaging app without bundled KosmicKrisp Vulkan ICD.',
            flush=True,
        )

    search_dirs = [gpu_build / 'lib', angle_lib]
    for bin_path in (
        rt_bin / 'qemu-system-x86_64',
        rt_bin / 'qemu-img',
        rt_libexec / 'virgl_render_server',
        rt_libexec / 'swtpm',
    ):
        relocate_macho(bin_path, rt_lib, False, search_dirs, copied_libs, queue)

    while queue:
        lib_path = queue.popleft()
        relocate_macho(lib_path, rt_lib, True, search_dirs, copied_libs, queue)

    bundle_sdl3_if_needed(rt_lib, copied_libs, queue, search_dirs)
    while queue:
        lib_path = queue.popleft()
        relocate_macho(lib_path, rt_lib, True, search_dirs, copied_libs, queue)

    # Verify bundled KosmicKrisp ICD links strictly against macOS system libraries only.
    bundled_kk = rt_lib / 'libvulkan_kosmickrisp.dylib'
    if bundled_kk.is_file():
        for dep in otool_deps(bundled_kk):
            if Path(dep).name == 'libvulkan_kosmickrisp.dylib' and dep.startswith('@rpath/'):
                continue
            if not is_system_dep(dep):
                raise RuntimeError(
                    f'Bundled KosmicKrisp dylib has unexpected non-system dependency: {dep}'
                )

    # Compatibility symlinks for dlopen unversioned names
    for link_name, target_name in (('libvirglrenderer.dylib', 'libvirglrenderer.1.dylib'),
                                   ('libepoxy.dylib', 'libepoxy.0.dylib')):
        link = rt_lib / link_name
        if not link.exists() and (rt_lib / target_name).exists():
            link.symlink_to(target_name)

    # Package Guest Tools ISO
    if not args.without_guest_tools:
        iso_dst = runtime / 'VirtualAeroGlassTools.iso'
        vjson_dst = runtime / 'GuestToolsVersion.json'
        if args.guest_tools_iso:
            src_iso = args.guest_tools_iso.resolve()
            if not src_iso.is_file():
                raise FileNotFoundError(f'Missing Guest Tools ISO: {src_iso}')
            shutil.copy2(src_iso, iso_dst)
            if args.tools_version_json is not None:
                src_vjson = args.tools_version_json.resolve()
                if not src_vjson.is_file():
                    raise FileNotFoundError(f'Missing Guest Tools version JSON: {src_vjson}')
                shutil.copy2(src_vjson, vjson_dst)
            else:
                extract_guest_tools_metadata_from_iso(src_iso, vjson_dst)
        else:
            cmd = [
                sys.executable, str(source / 'scripts/build-win7-guest-tools-iso.py'),
                '--output', str(iso_dst),
                '--version-json-out', str(vjson_dst),
            ]
            if args.build_manifest:
                manifest_path = args.build_manifest.resolve()
                if not manifest_path.is_file():
                    raise FileNotFoundError(f'Missing Windows driver build manifest: {manifest_path}')
                cmd += ['--build-manifest', str(manifest_path)]
            if args.win7_drivers:
                cmd += ['--drivers', str(args.win7_drivers)]
            if args.win7_agent:
                cmd += ['--agent', str(args.win7_agent)]
            setup_candidate = args.win7_setup
            if setup_candidate is None and args.win7_agent:
                sibling_setup = args.win7_agent.resolve().parent / 'Setup.exe'
                if sibling_setup.is_file():
                    setup_candidate = sibling_setup
            if setup_candidate is not None and setup_candidate.is_file():
                cmd += ['--setup', str(setup_candidate)]
            subprocess.run(cmd, check=True)
        if not vjson_dst.is_file():
            raise RuntimeError(f'Packaged Guest Tools metadata missing: {vjson_dst}')

    # Verify zero external /opt/homebrew or checkout references
    verify_portability(out_app)

    # Sign inside-out
    sign_flags = build_signing.codesign_flags(cert_info)
    for dylib in sorted(rt_lib.glob('*.dylib')):
        if not dylib.is_symlink():
            subprocess.run(sign_flags + [str(dylib)], check=True)
    subprocess.run(sign_flags + ['--identifier', 'com.aotianneo.chimeravm.virgl-render-server', str(rt_libexec / 'virgl_render_server')], check=True)
    subprocess.run(sign_flags + ['--identifier', 'com.aotianneo.chimeravm.swtpm', str(rt_libexec / 'swtpm')], check=True)
    subprocess.run(sign_flags + ['--identifier', 'com.aotianneo.chimeravm.qemu-img', str(rt_bin / 'qemu-img')], check=True)
    qemu_entitlements = source / 'support/QEMU.entitlements'
    if not qemu_entitlements.is_file():
        qemu_entitlements = qemu_src / 'accel/hvf/entitlements.plist'
    subprocess.run(sign_flags + ['--identifier', 'com.aotianneo.chimeravm.qemu', '--entitlements', str(qemu_entitlements), str(rt_bin / 'qemu-system-x86_64')], check=True)

    if embed_usb_helper:
        if not build_usb_deps.usb_deps_outputs_ready(usb_deps_root, source):
            build_usb_deps.build_usb_deps(source, usb_deps_root)
        usb_helper_receipt = runpy.run_path(str(source / 'scripts/build-usb-helper.py'))['build'](
            source,
            out_app,
            identity,
            dependencies=usb_deps_root,
            kind='usb',
            archs=('arm64',),
            check_freshness=False,
        )
        print(f'Embedded privileged USB helper: {usb_helper_receipt}', flush=True)
        # Re-verify bundle portability so the embedded helper cannot leak external dylibs.
        verify_portability(out_app)
    elif args.usb_helper == 'auto':
        print('Note: ad-hoc signing ("-") selected; skipping SMJobBless USB helper (pass --signing-identity local or a Developer ID to enable USB passthrough).', flush=True)

    build_usb_deps.stage_usb_licenses(source, out_app, usb_deps_root)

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

    smoke_check_runtime(out_app)

    print(f'Packaged self-contained runtime ({len(copied_libs)} relocated dylibs): {out_app}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
