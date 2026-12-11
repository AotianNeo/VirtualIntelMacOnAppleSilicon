#!/usr/bin/env python3
"""Fetch, patch, and build the host macOS runtime components (ANGLE, libepoxy, DXMT, virglrenderer, HybridHypervisor, QEMU)."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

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

        patch_rel = spec.get('patch')
        if patch_rel:
            patch_path = (repo_root / patch_rel).resolve()
            if not patch_path.is_file():
                raise FileNotFoundError(f'Missing patch file: {patch_path}')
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


def gpu_outputs_ready(gpu_build: Path, angle_include: Path) -> bool:
    required = [
        gpu_build / 'ANGLE.xcarchive/Products/usr/local/lib/libEGL.dylib',
        gpu_build / 'ANGLE.xcarchive/Products/usr/local/lib/libGLESv2.dylib',
        gpu_build / 'lib/libepoxy.0.dylib',
        gpu_build / 'lib/libdxmt-native.dylib',
        gpu_build / 'lib/libvirglrenderer.1.dylib',
        gpu_build / 'libexec/virgl_render_server',
        angle_include,
    ]
    return all(p.exists() for p in required)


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
               angle_include: Path, brew_prefix: Path) -> None:
    qemu_build.mkdir(parents=True, exist_ok=True)
    angle_lib = gpu_build / 'ANGLE.xcarchive/Products/usr/local/lib'
    pkg_cfg = f'{gpu_build / "lib/pkgconfig"}:{brew_prefix / "lib/pkgconfig"}'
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
        '--enable-tools',
        '--enable-hmp',
        '--disable-docs',
        '--disable-guest-agent',
        '--disable-werror',
        '--disable-rust',
        '--disable-plugins',
        f'--python={sys.executable}',
        f'-Dhvdbt_engine={hybrid_pkg}',
        '--enable-cocoa',
        '--enable-opengl',
        '--enable-virglrenderer',
        f'--extra-cflags=-I{angle_include}',
        f'--extra-ldflags=-L{angle_lib} -Wl,-rpath,@executable_path/../lib',
    ]
    run(configure_cmd, cwd=qemu_build, env=env)
    run(['ninja', '-C', str(qemu_build), 'qemu-system-x86_64', 'qemu-img'], env=env)


def main() -> int:
    source_root = Path(__file__).resolve().parents[1]
    repo_root = source_root.parent
    manifest_path = source_root / 'vendor/upstream-sources.json'

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--src-dir', type=Path, default=source_root / 'Build/GPU-src',
                        help='Checkout directory for upstream GPU dependencies')
    parser.add_argument('--gpu-build', type=Path, default=source_root / 'Build/GPU-arm64',
                        help='Prefix / output directory for ANGLE, libepoxy, DXMT, and virglrenderer')
    parser.add_argument('--qemu-build', type=Path, default=source_root / 'Build/QEMU-arm64',
                        help='QEMU build directory')
    parser.add_argument('--hybrid-build', type=Path, default=source_root / 'Build/HybridEngine',
                        help='HybridHypervisor build output directory')
    parser.add_argument('--llvm-prefix', type=Path,
                        help='Path to Homebrew llvm@15 prefix (auto-detected if omitted)')
    parser.add_argument('--component',
                        choices=('all', 'gpu', 'angle', 'libepoxy', 'dxmt', 'virglrenderer', 'hybrid', 'qemu'),
                        default='all',
                        help='Build only a specific component or the full runtime')
    parser.add_argument('--skip-fetch', action='store_true',
                        help='Reuse existing checkouts in --src-dir without cloning or patching')
    parser.add_argument('--skip-gpu-if-present', action='store_true',
                        help='Skip building ANGLE/libepoxy/DXMT/virglrenderer when all expected outputs already exist')
    args = parser.parse_args()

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
    want_virgl = want_gpu or comp == 'virglrenderer'
    want_hybrid = comp in ('all', 'hybrid')
    want_qemu = comp in ('all', 'qemu')

    angle_include = src_dir / 'WebKit/Source/ThirdParty/ANGLE/include'
    if args.skip_gpu_if_present and gpu_outputs_ready(gpu_build, angle_include):
        print(f'GPU runtime outputs already present in {gpu_build}; skipping GPU build.', flush=True)
        want_angle = want_epoxy = want_dxmt = want_virgl = False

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

    if want_virgl:
        virgl_dir = ensure_repo('virglrenderer', manifest['virglrenderer'], src_dir, repo_root, args.skip_fetch)
        pkg_cfg = f'{gpu_build / "lib/pkgconfig"}:{brew_prefix / "lib/pkgconfig"}'
        meson_build_install(
            virgl_dir,
            virgl_dir / 'build-arm64',
            [
                '-Dbuildtype=release',
                f'-Dc_args=-I{angle_include} -I{gpu_build / "include"} -Wno-gnu-zero-variadic-macro-arguments',
                '-Dvenus=false',
                '-Dneptune=true',
                '-Drender-server-worker=process',
                '-Dcheck-gl-errors=false',
                '-Dtests=false',
                f'-Dpkg_config_path={pkg_cfg}',
                f'-Dprefix={gpu_build}',
            ],
            env=ensure_pyyaml_env(src_dir),
        )

    hybrid_pkg = hybrid_build / 'Package'
    if want_hybrid:
        run([str(source_root / 'scripts/build-hybrid-engine'), str(hybrid_build), '--library-only'])

    if want_qemu:
        if not (hybrid_pkg / '.build/release/libEngine.a').is_file():
            raise FileNotFoundError(
                f'HybridHypervisor static library missing at {hybrid_pkg / ".build/release/libEngine.a"}. '
                'Build --component hybrid first.'
            )
        build_qemu(source_root / 'vendor/qemu', qemu_build, gpu_build, hybrid_pkg, angle_include, brew_prefix)

    print('Host runtime build completed successfully.', flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
