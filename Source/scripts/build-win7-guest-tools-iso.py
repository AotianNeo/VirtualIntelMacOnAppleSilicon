#!/usr/bin/env python3
"""Build VirtualAeroGlassTools.iso from pre-signed Win7 WDDM drivers and Guest Agent."""
import argparse
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

REQUIRED_DRIVER_FILES = (
    'viogpu3d.sys',
    'neptune_umd.dll',
    'neptune_umd_x86.dll',
    'viogpu3d.inf',
    'viogpu3d.cat',
    'vgpusrv.exe',
    'viogpuap.exe',
)


def find_latest_driver_pkg(win7_drivers_dir: Path) -> Path:
    candidates = []
    for entry in win7_drivers_dir.iterdir():
        if not entry.is_dir():
            continue
        m = re.fullmatch(r'pkg(\d+)', entry.name)
        if m and all((entry / f).is_file() for f in REQUIRED_DRIVER_FILES):
            candidates.append((int(m.group(1)), entry))
    if not candidates:
        raise FileNotFoundError(f'No complete signed pkgNNNNN directory found under {win7_drivers_dir}')
    candidates.sort(key=lambda item: item[0])
    return candidates[-1][1]


def extract_cert_from_cat(cat_path: Path, cert_out: Path) -> None:
    pkcs7 = subprocess.run(
        ['openssl', 'pkcs7', '-inform', 'DER', '-in', str(cat_path), '-print_certs'],
        capture_output=True,
        check=True,
    )
    subprocess.run(
        ['openssl', 'x509', '-outform', 'DER', '-out', str(cert_out)],
        input=pkcs7.stdout,
        check=True,
    )
    if not cert_out.is_file() or cert_out.stat().st_size < 128:
        raise RuntimeError(f'Failed to extract valid X.509 certificate from {cat_path}')


def parse_driver_version(inf_path: Path) -> str:
    text = inf_path.read_text(encoding='ascii', errors='replace')
    m = re.search(r'^DriverVer\s*=\s*(.+)$', text, re.MULTILINE)
    return m.group(1).strip() if m else 'unknown'


def write_crlf_file(src: Path | None, dst: Path, text: str | None = None) -> None:
    content = src.read_text(encoding='utf-8') if src is not None else (text or '')
    normalized = content.replace('\r\n', '\n').replace('\r', '\n').replace('\n', '\r\n')
    dst.write_bytes(normalized.encode('utf-8'))


def main() -> int:
    source = Path(__file__).resolve().parents[1]
    win7_dir = source / 'Build/Win7-Drivers'
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--drivers', type=Path, help='Path to signed pkgNNNNN driver directory')
    parser.add_argument('--agent', type=Path, default=win7_dir / 'agent/vag-agent.exe',
                        help='Path to vag-agent.exe')
    parser.add_argument('--output', type=Path, default=win7_dir / 'VirtualAeroGlassTools.iso',
                        help='Output ISO path')
    args = parser.parse_args()

    driver_dir = (args.drivers.resolve() if args.drivers else find_latest_driver_pkg(win7_dir))
    for name in REQUIRED_DRIVER_FILES:
        p = driver_dir / name
        if not p.is_file():
            raise FileNotFoundError(f'Missing required driver file: {p}')

    agent_exe = args.agent.resolve()
    if not agent_exe.is_file():
        raise FileNotFoundError(f'Missing Windows Guest Agent executable: {agent_exe}')

    tools_src = source / 'tools/WinGuestTools'
    install_bat = tools_src / 'InstallTools.bat'
    readme_txt = tools_src / 'README.txt'
    if not install_bat.is_file() or not readme_txt.is_file():
        raise FileNotFoundError(f'Missing installer scripts in {tools_src}')

    output_iso = args.output.resolve()
    output_iso.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix='vag-tools-iso-') as tmp:
        stage = Path(tmp) / 'VAG_TOOLS'
        (stage / 'drivers/viogpu3d').mkdir(parents=True)
        (stage / 'agent').mkdir(parents=True)
        (stage / 'cert').mkdir(parents=True)

        for name in REQUIRED_DRIVER_FILES:
            shutil.copy2(driver_dir / name, stage / 'drivers/viogpu3d' / name)

        shutil.copy2(agent_exe, stage / 'agent/vag-agent.exe')
        write_crlf_file(install_bat, stage / 'InstallTools.bat')
        write_crlf_file(readme_txt, stage / 'README.txt')

        extract_cert_from_cat(driver_dir / 'viogpu3d.cat', stage / 'cert/WDKTestCert.cer')

        driver_ver = parse_driver_version(driver_dir / 'viogpu3d.inf')
        write_crlf_file(
            None,
            stage / 'VERSION.txt',
            f'Product=Virtual Aero Glass Guest Tools\n'
            f'DriverPackage={driver_dir.name}\n'
            f'DriverVer={driver_ver}\n'
            f'Agent=vag-agent.exe\n',
        )

        lines = []
        for path in sorted(stage.rglob('*')):
            if path.is_file():
                rel = path.relative_to(stage).as_posix()
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                lines.append(f'{digest}  {rel}')
        write_crlf_file(None, stage / 'SHA256SUMS.txt', '\n'.join(lines) + '\n')

        tmp_iso = Path(tmp) / 'VirtualAeroGlassTools.iso'
        subprocess.run(
            ['hdiutil', 'makehybrid', '-iso', '-joliet', '-default-volume-name', 'VAG_TOOLS',
             '-o', str(tmp_iso), str(stage)],
            check=True,
        )
        shutil.move(str(tmp_iso), str(output_iso))

    print(f'Built Guest Tools ISO ({driver_dir.name}): {output_iso} ({output_iso.stat().st_size} bytes)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
