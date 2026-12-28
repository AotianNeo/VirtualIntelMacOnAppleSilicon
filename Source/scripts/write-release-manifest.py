#!/usr/bin/env python3
"""Generate release-manifest.json for GitHub Releases auto-update consumption."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import plistlib
import subprocess
import sys


def asset_digest(path: Path) -> tuple[int, str]:
    """Hash large release archives and guest ISOs without buffering both in memory."""
    digest = hashlib.sha256()
    size = 0
    with path.open('rb') as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    return size, digest.hexdigest()


def parse_version_txt(text: str) -> dict[str, str]:
    kv: dict[str, str] = {}
    for line in text.splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            kv[k.strip()] = v.strip()
    driver_ver = kv.get('DriverVer', '')
    driver_dotted = driver_ver.split(',', 1)[1].strip() if ',' in driver_ver else driver_ver
    return {
        'product': kv.get('Product', 'Virtual Aero Glass Guest Tools'),
        'driver_package': kv.get('DriverPackage', ''),
        'driver_ver': driver_ver,
        'driver_version': driver_dotted,
        'agent_version': kv.get('AgentVersion', '1.0'),
    }


def sign_manifest_payload(payload: bytes, key_path: Path) -> str:
    proc = subprocess.run(
        ['openssl', 'dgst', '-sha256', '-sign', str(key_path)],
        input=payload,
        capture_output=True,
        check=True,
    )
    return base64.b64encode(proc.stdout).decode('ascii')


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', type=Path, required=True, help='Path to packaged ChimeraVM.app')
    parser.add_argument('--zip', type=Path, required=True, help='Path to ChimeraVM-arm64.zip')
    parser.add_argument('--output', type=Path, required=True, help='Destination release-manifest.json')
    parser.add_argument('--tag', default='', help='Release tag name (e.g. v2.4.0)')
    parser.add_argument('--prerelease', choices=('auto', 'true', 'false'), default='auto',
                        help='Override prerelease flag in manifest (default: auto from version/tag)')
    parser.add_argument('--repo', default='AotianNeo/VirtualIntelMacOnAppleSilicon')
    parser.add_argument('--tools-iso', type=Path, help='Optional VirtualAeroGlassTools.iso path')
    parser.add_argument('--tools-version-json', type=Path, help='Optional GuestToolsVersion.json path')
    parser.add_argument('--ecdsa-key', type=Path, help='Optional ECDSA P-256 PEM private key for asset signing')
    args = parser.parse_args()

    app_path = args.app.resolve()
    zip_path = args.zip.resolve()
    if not app_path.is_dir():
        raise FileNotFoundError(f'Missing .app bundle: {app_path}')
    if not zip_path.is_file():
        raise FileNotFoundError(f'Missing ZIP archive: {zip_path}')

    plist_path = app_path / 'Contents/Info.plist'
    with plist_path.open('rb') as f:
        info = plistlib.load(f)

    version = str(info.get('VIMReleaseVersion') or info.get('CFBundleShortVersionString') or '').strip()
    if not version:
        raise RuntimeError(f'Info.plist lacks CFBundleShortVersionString: {plist_path}')
    build = str(info.get('CFBundleVersion') or '1').strip()
    min_macos = str(info.get('LSMinimumSystemVersion') or '14.0').strip()

    tag = args.tag.strip() or f'v{version}'
    if args.prerelease == 'true':
        prerelease = True
    elif args.prerelease == 'false':
        prerelease = False
    else:
        prerelease = '-' in version or '-' in tag

    zip_size, zip_sha256 = asset_digest(zip_path)

    asset: dict[str, object] = {
        'name': zip_path.name,
        'size': zip_size,
        'sha256': zip_sha256,
    }
    if args.ecdsa_key:
        canonical = f'ChimeraVM-Update-v1\n{version}\n{zip_sha256}\n{zip_size}'.encode('utf-8')
        asset['sig_ecdsa_p256'] = sign_manifest_payload(canonical, args.ecdsa_key.resolve())

    guest_tools: dict[str, object] = {}
    vjson_path = args.tools_version_json.resolve() if args.tools_version_json else (app_path / 'Contents/Resources/Runtime/GuestToolsVersion.json')
    if vjson_path.is_file():
        guest_tools = json.loads(vjson_path.read_text(encoding='utf-8'))

    if args.tools_iso and args.tools_iso.is_file():
        iso_size, iso_sha256 = asset_digest(args.tools_iso)
        guest_tools['iso_name'] = args.tools_iso.name
        guest_tools['iso_size'] = iso_size
        guest_tools['iso_sha256'] = iso_sha256

    manifest = {
        'schema': 1,
        'repository': args.repo,
        'tag': tag,
        'version': version,
        'build': build,
        'prerelease': prerelease,
        'min_macos': min_macos,
        'asset': asset,
        'guest_tools': guest_tools,
    }

    out = args.output.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
    print(f'Wrote release manifest ({version}, build {build}): {out}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
