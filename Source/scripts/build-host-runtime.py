#!/usr/bin/env python3
"""Fetch, patch, and build the macOS GPU, vTPM, USB, HybridHypervisor and QEMU runtime components."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

if sys.version_info < (3, 12):
    candidates = [os.environ.get('VIM_BUILD_PYTHON', '')]
    candidates += [shutil.which('python3.' + str(minor)) or '' for minor in (15, 14, 13, 12)]
    candidates += [str(Path(prefix) / ('opt/python@3.' + str(minor) + '/bin/python3.' + str(minor)))
                   for prefix in ('/opt/homebrew', '/usr/local') for minor in (15, 14, 13, 12)]
    for candidate in candidates:
        if not candidate or not Path(candidate).is_file():
            continue
        if subprocess.run([candidate, '-c', 'import sys;sys.exit(sys.version_info<(3,12))'],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            os.execv(candidate, [candidate, *sys.argv])
    sys.exit('Building requires Python 3.12 or later.')


sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_usb_deps as usb_deps_builder


def run(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess:
    print(f'+ {" ".join(str(c) for c in cmd)}', flush=True)
    return subprocess.run(cmd, cwd=str(cwd) if cwd else None, env=env, check=check)


def detect_brew_prefix() -> Path:
    brew = shutil.which('brew')
    if brew:
        out = subprocess.check_output([brew, '--prefix'], text=True).strip()
        if out:
            return Path(out)
    for cand in (Path('/opt/homebrew'), Path('/usr/local')):
        if cand.is_dir():
            return cand
    raise RuntimeError('Homebrew prefix not found; please install Homebrew dependencies first.')


def detect_llvm15(explicit: Path | None, brew_prefix: Path) -> Path:
    if explicit:
        p = explicit.resolve()
        if not p.is_dir():
            raise FileNotFoundError(f'Explicit --llvm-prefix does not exist: {p}')
        return p
    brew = shutil.which('brew')
    if brew:
        res = subprocess.run([brew, '--prefix', 'llvm@15'], capture_output=True, text=True)
        if res.returncode == 0:
            cand = Path(res.stdout.strip())
            if cand.is_dir():
                return cand
    for cand in (brew_prefix / 'opt/llvm@15', Path('/opt/homebrew/opt/llvm@15'), Path('/usr/local/opt/llvm@15')):
        if cand.is_dir():
            return cand
    raise FileNotFoundError('llvm@15 not found. Install via: brew install llvm@15')


def ensure_repo(name: str, spec: dict, src_dir: Path, repo_root: Path, skip_fetch: bool) -> Path:
    dest = src_dir / name
    if not skip_fetch:
        url = spec['url']
        commit = spec['commit']
        branch = spec.get('branch')
        sparse_paths = spec.get('sparse_paths') or []

        if not (dest / '.git').exists():
            dest.mkdir(parents=True, exist_ok=True)
            run(['git', 'init'], cwd=dest)
            run(['git', 'remote', 'add', 'origin', url], cwd=dest)
            if sparse_paths:
                run(['git', 'sparse-checkout', 'init', '--cone'], cwd=dest)
                run(['git', 'sparse-checkout', 'set', *sparse_paths], cwd=dest)
            fetch_res = subprocess.run(
                ['git', 'fetch', '--depth=1', '--filter=tree:0', 'origin', commit],
                cwd=str(dest),
            )
            if fetch_res.returncode != 0:
                if branch:
                    run(['git', 'fetch', '--depth=1', '--filter=tree:0', 'origin', branch], cwd=dest)
                    run(['git', 'fetch', '--depth=1', '--filter=tree:0', 'origin', commit], cwd=dest, check=False)
                else:
                    run(['git', 'fetch', 'origin', commit], cwd=dest)
            run(['git', 'checkout', '--detach', commit], cwd=dest)
            if not sparse_paths and (dest / '.gitmodules').is_file():
                sub_res = subprocess.run(
                    ['git', 'submodule', 'update', '--init', '--recursive', '--depth', '1'],
                    cwd=str(dest),
                )
                if sub_res.returncode != 0:
                    run(['git', 'submodule', 'update', '--init', '--recursive'], cwd=dest)
        else:
            head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=str(dest), text=True).strip()
            if head != commit:
                print(f'Warning: {dest} is at {head}, expected {commit} (skipping destructive reset).', flush=True)

        patch_rels = list(spec.get('patches') or [])
        if spec.get('patch'):
            patch_rels.append(spec['patch'])
        if patch_rels:
            patch_paths = []
            for patch_rel in patch_rels:
                patch_path = (repo_root / patch_rel).resolve()
                if not patch_path.is_file():
                    raise FileNotFoundError(f'Missing patch file: {patch_path}')
                patch_paths.append((patch_rel, patch_path))

            # If the final patch in an ordered stack is already applied, the full stack is present.
            last_rel, last_path = patch_paths[-1]
            top_rev_check = subprocess.run(
                ['git', 'apply', '--reverse', '--check', str(last_path)],
                cwd=str(dest),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if top_rev_check.returncode == 0:
                print(f'Patch stack already applied in {dest}: {", ".join(r for r, _ in patch_paths)}', flush=True)
            else:
                for patch_rel, patch_path in patch_paths:
                    rev_check = subprocess.run(
                        ['git', 'apply', '--reverse', '--check', str(patch_path)],
                        cwd=str(dest),
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    if rev_check.returncode != 0:
                        run(['git', 'apply', str(patch_path)], cwd=dest)
                    else:
                        print(f'Patch already applied in {dest}: {patch_rel}', flush=True)

    if not dest.is_dir():
        raise FileNotFoundError(f'Source checkout missing for {name}: {dest}')
    return dest


def detect_openssl_prefix(brew_prefix: Path) -> Path:
    brew = shutil.which('brew')
    for formula in ('openssl@3', 'openssl@4'):
        if brew:
            res = subprocess.run([brew, '--prefix', formula], capture_output=True, text=True)
            if res.returncode == 0:
                cand = Path(res.stdout.strip())
                if (cand / 'lib/pkgconfig/libcrypto.pc').is_file():
                    return cand
        for base in (brew_prefix, Path('/opt/homebrew'), Path('/usr/local')):
            cand = base / 'opt' / formula
            if (cand / 'lib/pkgconfig/libcrypto.pc').is_file():
                return cand
    raise FileNotFoundError('OpenSSL development files (libcrypto.pc) not found. Install via: brew install openssl@3')


def detect_glibtoolize(brew_prefix: Path) -> Path:
    for cand in (
        shutil.which('glibtoolize') or '',
        str(brew_prefix / 'bin/glibtoolize'),
        '/opt/homebrew/bin/glibtoolize',
        '/usr/local/bin/glibtoolize',
    ):
        if cand and Path(cand).is_file():
            return Path(cand)
    raise FileNotFoundError('GNU glibtoolize not found. Install via: brew install libtool')


def vtpm_outputs_ready(gpu_build: Path) -> bool:
    return (gpu_build / 'libexec/swtpm').is_file()


def build_vtpm(libtpms_dir: Path, swtpm_dir: Path, gpu_build: Path, brew_prefix: Path) -> None:
    """Build out-of-process BSD-3-Clause swtpm (statically linking BSD-2-Clause libtpms) into gpu_build/libexec/swtpm.

    Keeps libtpms staged in an isolated temporary prefix so libtpms/libcrypto are NEVER visible
    on QEMU's PKG_CONFIG_PATH (strict GPLv2-only QEMU vs Apache-2.0 OpenSSL separation).
    """
    openssl_prefix = detect_openssl_prefix(brew_prefix)
    glibtoolize = detect_glibtoolize(brew_prefix)
    ncpu = str(max(1, os.cpu_count() or 4))

    with tempfile.TemporaryDirectory(prefix='vag-vtpm-stage-') as stage_tmp:
        stage_prefix = Path(stage_tmp) / 'prefix'
        stage_prefix.mkdir(parents=True, exist_ok=True)

        env = os.environ.copy()
        brew_bin = str(brew_prefix / 'bin')
        path_parts = env.get('PATH', '').split(':') if env.get('PATH') else []
        if brew_bin not in path_parts:
            env['PATH'] = f'{brew_bin}:{env.get("PATH", "")}'
        env['LIBTOOLIZE'] = str(glibtoolize)
        env['PKG_CONFIG_PATH'] = (
            f'{stage_prefix / "lib/pkgconfig"}:'
            f'{openssl_prefix / "lib/pkgconfig"}:'
            f'{brew_prefix / "lib/pkgconfig"}'
        )
        env['CPPFLAGS'] = f'-I{openssl_prefix / "include"}'
        env['LDFLAGS'] = f'-L{openssl_prefix / "lib"}'
        env['NOCONFIGURE'] = '1'

        # 1. Build static TPM 2.0-only libtpms into isolated stage_prefix.
        run(['./autogen.sh'], cwd=libtpms_dir, env=env)
        libtpms_build = libtpms_dir / 'build-arm64'
        if libtpms_build.exists():
            shutil.rmtree(libtpms_build)
        libtpms_build.mkdir(parents=True, exist_ok=True)
        run(
            [
                str(libtpms_dir / 'configure'),
                f'--prefix={stage_prefix}',
                '--with-openssl',
                '--without-tpm1',
                '--with-tpm2',
                '--disable-shared',
                '--enable-static',
            ],
            cwd=libtpms_build,
            env=env,
        )
        run(['make', f'-j{ncpu}'], cwd=libtpms_build, env=env)
        run(['make', 'install'], cwd=libtpms_build, env=env)

        # 2. Build ONLY the swtpm daemon binary (no swtpm_setup/localca/cert/gnutls/tests).
        run(['./autogen.sh'], cwd=swtpm_dir, env=env)
        swtpm_build = swtpm_dir / 'build-arm64'
        if swtpm_build.exists():
            shutil.rmtree(swtpm_build)
        swtpm_build.mkdir(parents=True, exist_ok=True)
        run(
            [
                str(swtpm_dir / 'configure'),
                f'--prefix={stage_prefix}',
                '--with-openssl',
                '--without-gnutls',
                '--without-seccomp',
                '--without-cuse',
                '--without-selinux',
                '--disable-tests',
                '--disable-shared',
                '--enable-static',
            ],
            cwd=swtpm_build,
            env=env,
        )
        run(['make', '-C', 'src/utils', f'-j{ncpu}'], cwd=swtpm_build, env=env)
        run(['make', '-C', 'src/swtpm', f'-j{ncpu}', 'swtpm'], cwd=swtpm_build, env=env)

        swtpm_bin = swtpm_build / 'src/swtpm/swtpm'
        if not swtpm_bin.is_file():
            raise FileNotFoundError(f'Expected swtpm binary missing after build: {swtpm_bin}')

        # Verify libtpms was linked statically (zero libtpms/libswtpm dylib references).
        otool_out = subprocess.check_output(['otool', '-L', str(swtpm_bin)], text=True)
        for dep_line in otool_out.splitlines()[1:]:
            dep_name = Path(dep_line.strip().split(' (', 1)[0]).name.lower()
            if 'libtpms' in dep_name or 'libswtpm' in dep_name:
                raise RuntimeError(f'Expected static libtpms/libswtpm linkage in swtpm, found dynamic dep: {dep_line.strip()}')

        dst_libexec = gpu_build / 'libexec'
        dst_libexec.mkdir(parents=True, exist_ok=True)
        dst_swtpm = dst_libexec / 'swtpm'
        shutil.copy2(swtpm_bin, dst_swtpm)
        dst_swtpm.chmod(0o755)


def detect_kosmickrisp_dylib(explicit_sdk: Path | None, preferred_version: str | None = None) -> Path | None:
    """Locate libvulkan_kosmickrisp.dylib from an explicit Vulkan SDK, env var, or standard install."""
    def probe_root(root: Path) -> Path | None:
        if root.is_file() and root.name == 'libvulkan_kosmickrisp.dylib':
            return root.resolve()
        for rel in ('lib/libvulkan_kosmickrisp.dylib', 'macOS/lib/libvulkan_kosmickrisp.dylib'):
            cand = root / rel
            if cand.is_file():
                return cand.resolve()
        return None

    if explicit_sdk is not None:
        found = probe_root(explicit_sdk.expanduser())
        if not found:
            raise FileNotFoundError(
                f'libvulkan_kosmickrisp.dylib not found under explicit --vulkan-sdk path: {explicit_sdk}'
            )
        return found

    for env_key in ('VULKAN_SDK', 'VAG_VULKAN_SDK'):
        env_val = os.environ.get(env_key, '').strip()
        if not env_val:
            continue
        found = probe_root(Path(env_val).expanduser())
        if found:
            return found

    sdk_base = Path.home() / 'VulkanSDK'
    if sdk_base.is_dir():
        if preferred_version:
            found = probe_root(sdk_base / preferred_version)
            if found:
                return found
        version_dirs = sorted(
            (p for p in sdk_base.iterdir() if p.is_dir()),
            key=lambda p: tuple(int(part) if part.isdigit() else 0 for part in p.name.split('.')),
            reverse=True,
        )
        for vdir in version_dirs:
            found = probe_root(vdir)
            if found:
                return found

    usr_local = Path('/usr/local/lib/libvulkan_kosmickrisp.dylib')
    if usr_local.is_file():
        return usr_local.resolve()

    return None


def stage_kosmickrisp(src_dylib: Path, gpu_build: Path) -> Path:
    """Stage libvulkan_kosmickrisp.dylib into gpu_build/lib after verifying zero non-system deps."""
    otool_out = subprocess.check_output(['otool', '-L', str(src_dylib)], text=True)
    for dep_line in otool_out.splitlines()[1:]:
        dep = dep_line.strip().split(' (', 1)[0]
        if not dep:
            continue
        if 'moltenvk' in dep.lower():
            raise RuntimeError(f'Forbidden MoltenVK dependency in KosmicKrisp dylib {src_dylib}: {dep}')
        if Path(dep).name == 'libvulkan_kosmickrisp.dylib':
            continue
        if not dep.startswith(('/System/Library/', '/usr/lib/')):
            raise RuntimeError(
                f'Unexpected non-system dependency in KosmicKrisp dylib {src_dylib}: {dep}'
            )

    dst_lib = gpu_build / 'lib'
    dst_lib.mkdir(parents=True, exist_ok=True)
    dst = dst_lib / 'libvulkan_kosmickrisp.dylib'
    shutil.copy2(src_dylib.resolve(), dst)
    dst.chmod(0o755)
    print(f'Staged KosmicKrisp Vulkan ICD: {src_dylib} -> {dst}', flush=True)
    return dst


def gpu_outputs_ready(gpu_build: Path, angle_include: Path) -> bool:
    required = [
        gpu_build / 'ANGLE.xcarchive/Products/usr/local/lib/libEGL.dylib',
        gpu_build / 'ANGLE.xcarchive/Products/usr/local/lib/libGLESv2.dylib',
        gpu_build / 'lib/libepoxy.0.dylib',
        gpu_build / 'lib/libdxmt-native.dylib',
        gpu_build / 'lib/libd3dmetal-native.dylib',
        gpu_build / 'lib/libvirglrenderer.1.dylib',
        gpu_build / 'lib/pkgconfig/epoxy.pc',
        gpu_build / 'lib/pkgconfig/virglrenderer.pc',
        gpu_build / 'libexec/virgl_render_server',
        angle_include / 'EGL/egl.h',
    ]
    return all(p.is_file() for p in required)


def build_angle(webkit_dir: Path, gpu_build: Path) -> Path:
    angle_dir = webkit_dir / 'Source/ThirdParty/ANGLE'
    angle_proj = angle_dir / 'ANGLE.xcodeproj'
    archive_path = gpu_build / 'ANGLE.xcarchive'
    if archive_path.exists():
        shutil.rmtree(archive_path)
    run([
        'xcodebuild', 'archive',
        '-project', str(angle_proj),
        '-scheme', 'ANGLE',
        '-configuration', 'Release',
        '-destination', 'generic/platform=macOS',
        '-archivePath', str(archive_path),
        'ARCHS=arm64',
        'ONLY_ACTIVE_ARCH=NO',
        'CODE_SIGNING_ALLOWED=NO',
        'WEBCORE_LIBRARY_DIR=/usr/local/lib',
        'GCC_TREAT_WARNINGS_AS_ERRORS=NO',
        'WK_LIBCPP_ASSERTIONS_CFLAGS=-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST',
    ])
    for lib_name in ('libEGL.dylib', 'libGLESv2.dylib'):
        lib_path = archive_path / 'Products/usr/local/lib' / lib_name
        if not lib_path.is_file():
            raise FileNotFoundError(f'Expected ANGLE archive dylib missing: {lib_path}')
    return angle_dir / 'include'


def ensure_pyyaml_env(src_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    check = subprocess.run(['python3', '-c', 'import yaml'], env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if check.returncode == 0:
        return env
    venv_dir = src_dir / 'pyvenv'
    venv_py = venv_dir / 'bin/python3'
    if not venv_py.exists():
        run([sys.executable, '-m', 'venv', str(venv_dir)])
    venv_check = subprocess.run([str(venv_py), '-c', 'import yaml'],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if venv_check.returncode != 0:
        run([str(venv_dir / 'bin/pip'), 'install', 'pyyaml'])
    env['PATH'] = f'{venv_dir / "bin"}:{env.get("PATH", "")}'
    return env


def meson_build_install(src_dir: Path, build_dir: Path, options: list[str], env: dict[str, str] | None = None) -> None:
    if build_dir.exists():
        shutil.rmtree(build_dir)
    run(['meson', 'setup', str(build_dir), str(src_dir), *options], env=env)
    run(['ninja', '-C', str(build_dir), 'install'], env=env)


def build_qemu(qemu_src: Path, qemu_build: Path, gpu_build: Path, hybrid_pkg: Path,
               angle_include: Path, brew_prefix: Path, usb_deps: Path | None = None) -> None:
    qemu_build.mkdir(parents=True, exist_ok=True)
    angle_lib = gpu_build / 'ANGLE.xcarchive/Products/usr/local/lib'
    pkg_cfg_parts: list[str] = []
    if usb_deps is not None:
        pkg_cfg_parts.append(str(usb_deps / 'arm64/lib/pkgconfig'))
    pkg_cfg_parts.extend([str(gpu_build / 'lib/pkgconfig'), str(brew_prefix / 'lib/pkgconfig')])
    pkg_cfg = ':'.join(pkg_cfg_parts)
    env = os.environ.copy()
    env['PKG_CONFIG_PATH'] = pkg_cfg
    configure_cmd = [
        str(qemu_src / 'configure'),
        '--target-list=x86_64-softmmu',
        '--without-default-features',
        '--enable-tcg',
        '--disable-hvf',
        '--disable-pvg',
        '--enable-pixman',
        '--enable-slirp',
        '--enable-sdl',
        '--enable-coreaudio',
        '--enable-libusb',
        *(['--enable-usb-redir'] if usb_deps is not None else []),
        '--enable-tpm',
        '--enable-tools',
        '--enable-hmp',
        '--disable-docs',
        '--disable-guest-agent',
        '--disable-werror',
        '--disable-rust',
        '--disable-plugins',
        f'--python={sys.executable}',
        f'-Dhvdbt_engine={hybrid_pkg}',
        # --without-default-features also disables Meson's auto features.
        '-Dvmsvga3d=enabled',
        '-Dvmport_ext=enabled',
        '--enable-cocoa',
        '--enable-opengl',
        '--enable-virglrenderer',
        f'--extra-cflags=-I{angle_include}',
        f'--extra-ldflags=-L{angle_lib} -Wl,-rpath,@executable_path/../lib',
    ]
    run(configure_cmd, cwd=qemu_build, env=env)
    run(['ninja', '-C', str(qemu_build), 'qemu-system-x86_64', 'qemu-img'], env=env)
    qemu_bin = qemu_build / 'qemu-system-x86_64'
    if usb_deps is None:
        # Legacy callers can still use host libusb without usbredir. Keep
        # their existing license check and never try to run a cross build.
        qemu_deps = subprocess.check_output(['otool', '-L', str(qemu_bin)], text=True)
        for dep_line in qemu_deps.splitlines()[1:]:
            dep_name = Path(dep_line.strip().split(' (', 1)[0]).name.lower()
            if any(bad in dep_name for bad in ('libcrypto', 'libssl', 'libtpms', 'libswtpm')):
                raise RuntimeError(f'GPLv2 license boundary violation: qemu-system-x86_64 linked {dep_line.strip()}')
        return
    usb_deps_builder.verify_qemu_linkage(qemu_bin, (gpu_build / 'lib', angle_lib, brew_prefix / 'lib'))
    usb_help = subprocess.run([str(qemu_bin), '-device', 'usb-redir,help'], capture_output=True, text=True)
    if usb_help.returncode != 0:
        raise RuntimeError(f'qemu-system-x86_64 lacks usb-redir device support:\n{usb_help.stdout}\n{usb_help.stderr}')


def main() -> int:
    source_root = Path(__file__).resolve().parents[1]
    repo_root = source_root.parent
    manifest_path = source_root / 'vendor/upstream-sources.json'

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--src-dir', type=Path, default=source_root / 'Build/GPU-src',
                        help='Checkout directory for upstream GPU dependencies')
    parser.add_argument('--gpu-build', type=Path, default=source_root / 'Build/GPU-arm64',
                        help='Prefix / output directory for ANGLE, libepoxy, DXMT, D3DMetal, and virglrenderer')
    parser.add_argument('--qemu-build', type=Path, default=source_root / 'Build/QEMU-arm64',
                        help='QEMU build directory')
    parser.add_argument('--hybrid-build', type=Path, default=source_root / 'Build/HybridEngine',
                        help='HybridHypervisor build output directory')
    parser.add_argument('--usb-deps', type=Path, default=source_root / 'Build/USBDeps-arm64',
                        help='Prefix / output directory for static arm64 libusb and usbredir dependencies')
    parser.add_argument('--llvm-prefix', type=Path,
                        help='Path to Homebrew llvm@15 prefix (auto-detected if omitted)')
    parser.add_argument('--vulkan-sdk', type=Path,
                        help='Path to LunarG Vulkan SDK root or libvulkan_kosmickrisp.dylib (falls back to VULKAN_SDK / ~/VulkanSDK)')
    parser.add_argument('--component',
                        choices=('all', 'gpu', 'angle', 'libepoxy', 'dxmt', 'd3dmetal', 'virglrenderer', 'kosmickrisp', 'vtpm', 'usb', 'hybrid', 'qemu'),
                        default='all',
                        help='Build only a specific component or the full runtime')
    parser.add_argument('--skip-fetch', action='store_true',
                        help='Reuse existing checkouts in --src-dir without cloning or patching')
    parser.add_argument('--skip-gpu-if-present', action='store_true',
                        help='Skip building ANGLE/libepoxy/DXMT/D3DMetal/virglrenderer when all expected outputs already exist')
    args = parser.parse_args()

    usb_deps = args.usb_deps.resolve()
    if args.component == 'usb':
        usb_deps_builder.build_usb_deps(source_root, usb_deps, force_rebuild=True)
        return 0

    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    src_dir = args.src_dir.resolve()
    gpu_build = args.gpu_build.resolve()
    qemu_build = args.qemu_build.resolve()
    hybrid_build = args.hybrid_build.resolve()
    brew_prefix = detect_brew_prefix()

    comp = args.component
    want_gpu = comp in ('all', 'gpu')
    want_angle = want_gpu or comp == 'angle'
    want_epoxy = want_gpu or comp == 'libepoxy'
    want_dxmt = want_gpu or comp == 'dxmt'
    want_d3dmetal = want_gpu or comp == 'd3dmetal'
    want_virgl = want_gpu or comp == 'virglrenderer'
    want_kosmickrisp = want_gpu or comp in ('virglrenderer', 'kosmickrisp')
    want_vtpm = comp in ('all', 'vtpm')
    want_hybrid = comp in ('all', 'hybrid')
    want_qemu = comp in ('all', 'qemu')

    angle_include = src_dir / 'WebKit/Source/ThirdParty/ANGLE/include'
    if args.skip_gpu_if_present and gpu_outputs_ready(gpu_build, angle_include):
        print(f'GPU runtime outputs already present in {gpu_build}; skipping GPU build.', flush=True)
        want_angle = want_epoxy = want_dxmt = want_d3dmetal = want_virgl = False
    if args.skip_gpu_if_present and comp == 'all' and vtpm_outputs_ready(gpu_build):
        print(f'vTPM runtime output already present in {gpu_build / "libexec/swtpm"}; skipping vTPM build.', flush=True)
        want_vtpm = False

    gpu_build.mkdir(parents=True, exist_ok=True)

    if want_angle:
        webkit_dir = ensure_repo('WebKit', manifest['webkit_angle'], src_dir, repo_root, args.skip_fetch)
        angle_include = build_angle(webkit_dir, gpu_build)

    if want_epoxy:
        epoxy_dir = ensure_repo('libepoxy', manifest['libepoxy'], src_dir, repo_root, args.skip_fetch)
        meson_build_install(
            epoxy_dir,
            epoxy_dir / 'build',
            [
                '-Dbuildtype=release',
                f'-Dc_args=-I{angle_include}',
                '-Degl=yes',
                '-Dx11=false',
                '-Dtests=false',
                f'-Dprefix={gpu_build}',
            ],
        )

    if want_dxmt:
        llvm_prefix = detect_llvm15(args.llvm_prefix, brew_prefix)
        dxmt_dir = ensure_repo('dxmt', manifest['dxmt'], src_dir, repo_root, args.skip_fetch)
        meson_build_install(
            dxmt_dir,
            dxmt_dir / 'build-native',
            [
                '-Dbuildtype=release',
                f'-Dnative_llvm_path={llvm_prefix}',
                f'-Dprefix={gpu_build}',
            ],
        )

    if want_d3dmetal:
        d3dmetal_dir = ensure_repo('d3dmetal-native', manifest['d3dmetal_native'], src_dir, repo_root, args.skip_fetch)
        meson_build_install(
            d3dmetal_dir,
            d3dmetal_dir / 'build-arm64',
            [
                '-Dbuildtype=release',
                '-Dtests=disabled',
                '-Ddev_framework_path=/Library/Frameworks/D3DMetal.framework/Versions/A/D3DMetal',
                f'-Dprefix={gpu_build}',
            ],
        )

    if want_virgl:
        virgl_dir = ensure_repo('virglrenderer', manifest['virglrenderer'], src_dir, repo_root, args.skip_fetch)
        pkg_cfg = f'{gpu_build / "lib/pkgconfig"}:{brew_prefix / "lib/pkgconfig"}'
        meson_build_install(
            virgl_dir,
            virgl_dir / 'build-arm64',
            [
                '-Dbuildtype=release',
                f'-Dc_args=-I{angle_include} -I{gpu_build / "include"} -Wno-gnu-zero-variadic-macro-arguments',
                '-Dvenus=true',
                '-Dneptune=true',
                '-Drender-server-worker=process',
                '-Dcheck-gl-errors=false',
                '-Dtests=false',
                f'-Dpkg_config_path={pkg_cfg}',
                f'-Dprefix={gpu_build}',
            ],
            env=ensure_pyyaml_env(src_dir),
        )

    if want_kosmickrisp and (args.vulkan_sdk is not None or not (gpu_build / 'lib/libvulkan_kosmickrisp.dylib').is_file() or comp in ('virglrenderer', 'kosmickrisp')):
        kk_spec = manifest.get('kosmickrisp_sdk') or {}
        kk_dylib = detect_kosmickrisp_dylib(args.vulkan_sdk, kk_spec.get('version'))
        if kk_dylib is not None:
            stage_kosmickrisp(kk_dylib, gpu_build)
        else:
            print(
                'Note: Vulkan SDK / libvulkan_kosmickrisp.dylib not found; skipping KosmicKrisp staging '
                '(pass --vulkan-sdk or set VULKAN_SDK to bundle Vulkan 1.4 / Venus support).',
                flush=True,
            )

    if want_vtpm:
        libtpms_dir = ensure_repo('libtpms', manifest['libtpms'], src_dir, repo_root, args.skip_fetch)
        swtpm_dir = ensure_repo('swtpm', manifest['swtpm'], src_dir, repo_root, args.skip_fetch)
        build_vtpm(libtpms_dir, swtpm_dir, gpu_build, brew_prefix)

    if want_qemu:
        # The builder verifies both the input stamp and every staged file
        # (including the libusb license) before reusing a cached build.
        usb_deps_builder.build_usb_deps(source_root, usb_deps)

    hybrid_pkg = hybrid_build / 'Package'
    if want_hybrid:
        hybrid_env = os.environ.copy()
        py_bin_dir = Path(sys.executable).resolve().parent
        if (py_bin_dir / 'python3').is_file():
            hybrid_env['PATH'] = f'{py_bin_dir}:{hybrid_env.get("PATH", "")}'
        if args.skip_fetch:
            hybrid_env['VIM_ZYDIS_SKIP_FETCH'] = '1'
        run([str(source_root / 'scripts/build-hybrid-engine'), str(hybrid_build), '--library-only'], env=hybrid_env)

    if want_qemu:
        if not (hybrid_pkg / '.build/release/libEngine.a').is_file():
            raise FileNotFoundError(
                f'HybridHypervisor static library missing at {hybrid_pkg / ".build/release/libEngine.a"}. '
                'Build --component hybrid first.'
            )
        build_qemu(source_root / 'vendor/qemu', qemu_build, gpu_build, hybrid_pkg, angle_include, brew_prefix, usb_deps=usb_deps)

    print('Host runtime build completed successfully.', flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
