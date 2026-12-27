#!/usr/bin/env python3
"""Fetch, cache, and stage official minimal-decoder Zydis sources for HybridHypervisor."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

# Exact core + decoder .c file set from Zydis v4.1.1 CMakeLists.txt / meson.build
# when DECODER=ON, MINIMAL_MODE=ON, ENCODER=OFF, FORMATTER=OFF, AVX512=OFF, KNC=OFF, SEGMENT=OFF.
OFFICIAL_MINIMAL_DECODER_SOURCES = [
    'MetaInfo.c',
    'Mnemonic.c',
    'Register.c',
    'SharedData.c',
    'String.c',
    'Utils.c',
    'Zydis.c',
    'Decoder.c',
    'DecoderData.c',
]


def run(cmd: list[str], cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess:
    print(f'+ {" ".join(str(c) for c in cmd)}', flush=True)
    return subprocess.run(cmd, cwd=str(cwd) if cwd else None, check=check)


def is_staged_current(dest: Path, stamp_payload: dict) -> bool:
    stamp_path = dest / '.zydis-stamp'
    if not stamp_path.is_file():
        return False
    try:
        existing = json.loads(stamp_path.read_text(encoding='utf-8'))
    except (OSError, json.JSONDecodeError):
        return False
    if existing != stamp_payload:
        return False
    required = [
        dest / 'LICENSE',
        dest / 'include/Zydis/Zydis.h',
        dest / 'zycore/include/Zycore/Defines.h',
        dest / 'src/Generated',
    ] + [dest / 'src' / name for name in OFFICIAL_MINIMAL_DECODER_SOURCES]
    return all(p.exists() for p in required)


def ensure_zydis_checkout(spec: dict, cache_dir: Path, repo_root: Path, skip_fetch: bool) -> None:
    url = spec['url']
    commit = spec['commit']
    branch = spec.get('branch') or spec.get('tag')
    tag = spec.get('tag')

    if not skip_fetch:
        if not (cache_dir / '.git').exists():
            cache_dir.mkdir(parents=True, exist_ok=True)
            run(['git', 'init'], cwd=cache_dir)
            run(['git', 'remote', 'add', 'origin', url], cwd=cache_dir)
            fetch_res = subprocess.run(
                ['git', 'fetch', '--depth=1', '--filter=tree:0', 'origin', commit],
                cwd=str(cache_dir),
            )
            if fetch_res.returncode != 0:
                ref = branch or tag
                if ref:
                    run(['git', 'fetch', '--depth=1', '--filter=tree:0', 'origin', ref], cwd=cache_dir)
                    run(['git', 'fetch', '--depth=1', '--filter=tree:0', 'origin', commit], cwd=cache_dir, check=False)
                else:
                    run(['git', 'fetch', 'origin', commit], cwd=cache_dir)
            run(['git', 'checkout', '--detach', commit], cwd=cache_dir)
        else:
            head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=str(cache_dir), text=True).strip()
            if head != commit:
                fetch_res = subprocess.run(
                    ['git', 'fetch', '--depth=1', '--filter=tree:0', 'origin', commit],
                    cwd=str(cache_dir),
                )
                if fetch_res.returncode != 0:
                    ref = tag or branch
                    if ref:
                        run(['git', 'fetch', '--depth=1', '--filter=tree:0', 'origin', ref], cwd=cache_dir)
                        run(['git', 'fetch', '--depth=1', '--filter=tree:0', 'origin', commit], cwd=cache_dir, check=False)
                    else:
                        run(['git', 'fetch', 'origin', commit], cwd=cache_dir)
                run(['git', 'checkout', '--detach', commit], cwd=cache_dir)

        sub_res = subprocess.run(
            ['git', 'submodule', 'update', '--init', '--recursive', '--depth', '1', 'dependencies/zycore'],
            cwd=str(cache_dir),
        )
        if sub_res.returncode != 0:
            run(['git', 'submodule', 'update', '--init', '--recursive', 'dependencies/zycore'], cwd=cache_dir)

        patch_rel = spec.get('patch')
        if patch_rel:
            patch_path = (repo_root / patch_rel).resolve()
            if not patch_path.is_file():
                raise FileNotFoundError(f'Missing Zydis patch file: {patch_path}')
            rev_check = subprocess.run(
                ['git', 'apply', '--reverse', '--check', str(patch_path)],
                cwd=str(cache_dir),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if rev_check.returncode != 0:
                run(['git', 'apply', str(patch_path)], cwd=cache_dir)
            else:
                print(f'Patch already applied in {cache_dir}: {patch_rel}', flush=True)
    else:
        if (cache_dir / '.git').exists():
            head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=str(cache_dir), text=True).strip()
            if head != commit:
                print(f'Warning: {cache_dir} is at {head}, expected {commit} (--skip-fetch).', flush=True)

    if not cache_dir.is_dir():
        raise FileNotFoundError(f'Zydis cache directory missing (--skip-fetch set?): {cache_dir}')

    required_cache = [
        cache_dir / 'LICENSE',
        cache_dir / 'include/Zydis/Zydis.h',
        cache_dir / 'dependencies/zycore/include/Zycore/Defines.h',
        cache_dir / 'src/Generated',
    ] + [cache_dir / 'src' / name for name in OFFICIAL_MINIMAL_DECODER_SOURCES]
    missing = [p for p in required_cache if not p.exists()]
    if missing:
        raise FileNotFoundError(f'Missing required Zydis/Zycore files in {cache_dir}: {missing[0]}')


def stage_zydis(cache_dir: Path, dest: Path, stamp_payload: dict) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_dir = dest.with_name(dest.name + '.tmp')
    old_dir = dest.with_name(dest.name + '.old')
    if tmp_dir.exists():
        shutil.rmtree(tmp_dir)
    if old_dir.exists():
        shutil.rmtree(old_dir)

    tmp_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(cache_dir / 'LICENSE', tmp_dir / 'LICENSE')
    shutil.copytree(cache_dir / 'include', tmp_dir / 'include')
    (tmp_dir / 'zycore').mkdir(parents=True, exist_ok=True)
    shutil.copytree(cache_dir / 'dependencies/zycore/include', tmp_dir / 'zycore/include')
    (tmp_dir / 'src').mkdir(parents=True, exist_ok=True)
    shutil.copytree(cache_dir / 'src/Generated', tmp_dir / 'src/Generated')
    for name in OFFICIAL_MINIMAL_DECODER_SOURCES:
        shutil.copy2(cache_dir / 'src' / name, tmp_dir / 'src' / name)

    (tmp_dir / '.zydis-stamp').write_text(
        json.dumps(stamp_payload, indent=2, sort_keys=True) + '\n',
        encoding='utf-8',
    )

    if dest.exists():
        dest.rename(old_dir)
    tmp_dir.rename(dest)
    if old_dir.exists():
        shutil.rmtree(old_dir)


def main() -> int:
    source_root = Path(__file__).resolve().parents[1]
    repo_root = source_root.parent
    default_manifest = source_root / 'vendor/upstream-sources.json'
    default_cache = Path(os.environ.get('VIM_ZYDIS_CACHE') or (source_root / 'Build/Vendor-src/zydis'))
    default_dest = source_root / 'HybridHypervisor/Sources/CEngine/generated/zydis'

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', type=Path, default=default_manifest,
                        help='Path to upstream-sources.json')
    parser.add_argument('--cache-dir', type=Path, default=default_cache,
                        help='Cached upstream Zydis git checkout directory')
    parser.add_argument('--dest', type=Path, default=default_dest,
                        help='Destination directory inside CEngine/generated/')
    parser.add_argument('--skip-fetch', action='store_true',
                        help='Reuse existing cache without network fetches')
    args = parser.parse_args()

    skip_fetch = args.skip_fetch or os.environ.get('VIM_ZYDIS_SKIP_FETCH') == '1'
    manifest = json.loads(args.manifest.resolve().read_text(encoding='utf-8'))
    if 'zydis' not in manifest:
        raise KeyError(f'Missing "zydis" entry in {args.manifest}')
    spec = manifest['zydis']

    stamp_payload = {
        'commit': spec['commit'],
        'tag': spec.get('tag') or spec.get('branch') or '',
        'profile': 'official-minimal-decoder',
        'sources': OFFICIAL_MINIMAL_DECODER_SOURCES,
    }

    dest = args.dest.resolve()
    if is_staged_current(dest, stamp_payload):
        return 0

    cache_dir = args.cache_dir.resolve()
    ensure_zydis_checkout(spec, cache_dir, repo_root, skip_fetch)
    stage_zydis(cache_dir, dest, stamp_payload)
    print(f'Staged Zydis {stamp_payload["tag"]} ({stamp_payload["commit"][:12]}) -> {dest}', flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
