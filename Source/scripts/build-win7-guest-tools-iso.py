#!/usr/bin/env python3
"""Build VirtualAeroGlassTools.iso from pre-signed multi-OS drivers and Guest Agent."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from win7_cert_validation import CertValidationError, ValidatedCertChain, validate_catalog_file
from win7_pe_validation import validate_iso_staging_dir

REQUIRED_DRIVER_FILES = (
    'viogpu3d.sys',
    'neptune_umd.dll',
    'neptune_umd_x86.dll',
    'viogpu3d.inf',
    'viogpu3d.cat',
    'vgpusrv.exe',
    'viogpuap.exe',
)

REQUIRED_DRIVER_FILES_X86 = (
    'viogpu3d.sys',
    'neptune_umd.dll',
    'viogpu3d.inf',
    'viogpu3d.cat',
    'vgpusrv.exe',
    'viogpuap.exe',
)

OPTIONAL_GRAPHICS_ICD_FILES_X64 = (
    'vulkan_virtio.dll',
    'vulkan_virtio_x86.dll',
    'virtio_icd.json',
    'virtio_icd_x86.json',
    'libgallium_wgl.dll',
    'libgallium_wgl_x86.dll',
    'dxil.dll',
    'dxil_x86.dll',
)

OPTIONAL_GRAPHICS_ICD_FILES_X86 = (
    'vulkan_virtio.dll',
    'virtio_icd.json',
    'libgallium_wgl.dll',
    'dxil.dll',
)

REQUIRED_DRIVER_FILES_XP_X86 = (
    'vagvbe.sys',
    'viogpu_xp.inf',
)

REQUIRED_VIOFS_FILES = (
    'viofs.sys',
    'viofs.inf',
    'viofs.cat',
)

MANIFEST_OPTIONAL_VIOFS_KEYS = (
    'win7_x64',
    'win7_x86',
    'modern_x64',
    'modern_x86',
)

MANIFEST_REQUIRED_DRIVER_KEYS = (
    'win7_x64',
    'win7_x86',
    'win8_x64',
    'win8_x86',
    'modern_x64',
    'modern_x86',
    'xp_x86',
)

MANIFEST_OPTIONAL_DRIVER_KEYS = (
    'vista_x64',
    'vista_x86',
)

MANIFEST_REQUIRED_AGENT_KEYS = ('x64', 'x86', 'setup')


def find_latest_driver_pkg(win7_drivers_dir: Path, suffix: str = '', required_files=REQUIRED_DRIVER_FILES) -> Path:
    candidates = []
    pattern = re.compile(rf'pkg(\d+){re.escape(suffix)}$')
    for entry in win7_drivers_dir.iterdir():
        if not entry.is_dir():
            continue
        m = pattern.fullmatch(entry.name)
        if m and all((entry / f).is_file() for f in required_files):
            candidates.append((int(m.group(1)), entry))
    if not candidates:
        raise FileNotFoundError(f'No complete signed pkgNNNNN{suffix} directory found under {win7_drivers_dir}')
    candidates.sort(key=lambda item: item[0])
    return candidates[-1][1]


def _resolve_manifest_rel_path(base_dir: Path, rel_value: object, field_name: str) -> Path:
    if not isinstance(rel_value, str) or not rel_value.strip():
        raise ValueError(f'build-manifest field {field_name!r} must be a non-empty relative path string')
    norm = rel_value.strip().replace('\\', '/')
    rel_path = Path(norm)
    if rel_path.is_absolute() or '..' in rel_path.parts:
        raise ValueError(f'build-manifest field {field_name!r} must not be absolute or escape manifest dir: {rel_value!r}')
    resolved = (base_dir / rel_path).resolve()
    try:
        resolved.relative_to(base_dir)
    except ValueError as exc:
        raise ValueError(f'build-manifest field {field_name!r} escapes manifest root: {rel_value!r}') from exc
    return resolved


def load_build_manifest(manifest_path: Path) -> dict[str, object]:
    """Load and validate build-manifest.json emitted by build-win7-drivers.ps1."""
    mpath = manifest_path.resolve()
    if not mpath.is_file():
        raise FileNotFoundError(f'Build manifest not found: {mpath}')
    raw = json.loads(mpath.read_text(encoding='utf-8'))
    if not isinstance(raw, dict):
        raise ValueError(f'Build manifest must be a JSON object: {mpath}')
    if raw.get('schema_version') != 1:
        raise ValueError(f'Unsupported build-manifest schema_version {raw.get("schema_version")!r} in {mpath} (expected 1)')

    base_dir = mpath.parent
    drivers_obj = raw.get('drivers')
    if not isinstance(drivers_obj, dict):
        raise ValueError(f'Build manifest missing "drivers" object: {mpath}')
    resolved_drivers: dict[str, Path] = {}
    for key in MANIFEST_REQUIRED_DRIVER_KEYS:
        if key not in drivers_obj:
            raise ValueError(f'Build manifest missing required drivers.{key} entry: {mpath}')
        p = _resolve_manifest_rel_path(base_dir, drivers_obj[key], f'drivers.{key}')
        if not p.is_dir():
            raise FileNotFoundError(f'Build manifest drivers.{key} directory not found: {p}')
        resolved_drivers[key] = p
    for key in MANIFEST_OPTIONAL_DRIVER_KEYS:
        if key in drivers_obj and drivers_obj[key] is not None:
            p = _resolve_manifest_rel_path(base_dir, drivers_obj[key], f'drivers.{key}')
            if not p.is_dir():
                raise FileNotFoundError(f'Build manifest drivers.{key} directory not found: {p}')
            resolved_drivers[key] = p

    agent_obj = raw.get('agent')
    if not isinstance(agent_obj, dict):
        raise ValueError(f'Build manifest missing "agent" object: {mpath}')
    resolved_agent: dict[str, Path] = {}
    for key in MANIFEST_REQUIRED_AGENT_KEYS:
        if key not in agent_obj:
            raise ValueError(f'Build manifest missing required agent.{key} entry: {mpath}')
        p = _resolve_manifest_rel_path(base_dir, agent_obj[key], f'agent.{key}')
        if not p.is_file():
            raise FileNotFoundError(f'Build manifest agent.{key} file not found: {p}')
        resolved_agent[key] = p

    viofs_present = [k for k in ('viofs', 'virtiofs', 'winfsp') if raw.get(k) is not None]
    if viofs_present and len(viofs_present) != 3:
        missing = [k for k in ('viofs', 'virtiofs', 'winfsp') if raw.get(k) is None]
        raise ValueError(
            f'Build manifest has partial VirtIO-FS configuration (present={viofs_present}, '
            f'missing={missing}): {mpath}'
        )

    resolved_viofs: dict[str, Path] = {}
    viofs_obj = raw.get('viofs')
    if viofs_obj is not None:
        if not isinstance(viofs_obj, dict):
            raise ValueError(f'Build manifest "viofs" must be a JSON object: {mpath}')
        for key in MANIFEST_OPTIONAL_VIOFS_KEYS:
            if key not in viofs_obj:
                raise ValueError(f'Build manifest "viofs" missing required key viofs.{key}: {mpath}')
            p = _resolve_manifest_rel_path(base_dir, viofs_obj[key], f'viofs.{key}')
            if not p.is_dir():
                raise FileNotFoundError(f'Build manifest viofs.{key} directory not found: {p}')
            resolved_viofs[key] = p

    resolved_virtiofs: dict[str, Path] = {}
    virtiofs_obj = raw.get('virtiofs')
    if virtiofs_obj is not None:
        if not isinstance(virtiofs_obj, dict):
            raise ValueError(f'Build manifest "virtiofs" must be a JSON object: {mpath}')
        for key in ('x64', 'x86'):
            if key not in virtiofs_obj:
                raise ValueError(f'Build manifest "virtiofs" missing required key virtiofs.{key}: {mpath}')
            p = _resolve_manifest_rel_path(base_dir, virtiofs_obj[key], f'virtiofs.{key}')
            if not p.is_file():
                raise FileNotFoundError(f'Build manifest virtiofs.{key} file not found: {p}')
            resolved_virtiofs[key] = p

    resolved_winfsp: dict[str, object] | None = None
    winfsp_obj = raw.get('winfsp')
    if winfsp_obj is not None:
        if not isinstance(winfsp_obj, dict):
            raise ValueError(f'Build manifest "winfsp" must be a JSON object: {mpath}')
        msi_path = _resolve_manifest_rel_path(base_dir, winfsp_obj.get('msi'), 'winfsp.msi')
        if not msi_path.is_file():
            raise FileNotFoundError(f'Build manifest winfsp.msi file not found: {msi_path}')
        resolved_winfsp = {
            'msi': msi_path,
            'version': str(winfsp_obj.get('version') or '').strip(),
            'sha256': str(winfsp_obj.get('sha256') or '').strip().lower(),
        }

    resolved_vulkan_loader: dict[str, Path] = {}
    vk_loader_obj = raw.get('vulkan_loader')
    if vk_loader_obj is not None:
        if not isinstance(vk_loader_obj, dict):
            raise ValueError(f'Build manifest "vulkan_loader" must be a JSON object: {mpath}')
        for key in ('x64', 'x86'):
            if key in vk_loader_obj:
                p = _resolve_manifest_rel_path(base_dir, vk_loader_obj[key], f'vulkan_loader.{key}')
                if not p.is_file():
                    raise FileNotFoundError(f'Build manifest vulkan_loader.{key} file not found: {p}')
                resolved_vulkan_loader[key] = p

    return {
        'raw': raw,
        'base_dir': base_dir,
        'drivers': resolved_drivers,
        'agent': resolved_agent,
        'viofs': resolved_viofs,
        'virtiofs': resolved_virtiofs,
        'winfsp': resolved_winfsp,
        'vulkan_loader': resolved_vulkan_loader,
        'driver_cert_thumbprint': str(raw.get('driver_cert_thumbprint') or '').strip().upper(),
        'driver_cert_mode': str(raw.get('driver_cert_mode') or '').strip(),
    }


def _write_der_cert_checked(der: bytes, cert_out: Path) -> None:
    if len(der) < 128 or der[0] != 0x30:
        raise RuntimeError(f'Refusing to write malformed DER certificate to {cert_out}')
    cert_out.parent.mkdir(parents=True, exist_ok=True)
    cert_out.write_bytes(der)


def _assert_same_cert_chain(
    primary: ValidatedCertChain,
    other: ValidatedCertChain,
    other_label: str,
) -> None:
    if other.leaf.sha256_thumbprint != primary.leaf.sha256_thumbprint:
        if other_label == 'x86':
            raise CertValidationError(
                f'x64 and x86 catalogs are signed with different certificates: '
                f'x64={primary.leaf.sha1_thumbprint} ({primary.leaf.subject_summary}) vs '
                f'x86={other.leaf.sha1_thumbprint} ({other.leaf.subject_summary})'
            )
        raise CertValidationError(
            f'win7_x64 and {other_label} catalogs are signed with different certificates: '
            f'win7_x64={primary.leaf.sha1_thumbprint} ({primary.leaf.subject_summary}) vs '
            f'{other_label}={other.leaf.sha1_thumbprint} ({other.leaf.subject_summary})'
        )
    if (
        other.mode != primary.mode
        or [c.sha256_thumbprint for c in other.roots]
        != [c.sha256_thumbprint for c in primary.roots]
        or [c.sha256_thumbprint for c in other.intermediates]
        != [c.sha256_thumbprint for c in primary.intermediates]
    ):
        if other_label == 'x86':
            raise CertValidationError(
                f'x64 and x86 catalogs have inconsistent certificate chains '
                f'(x64 mode={primary.mode}, x86 mode={other.mode})'
            )
        raise CertValidationError(
            f'win7_x64 and {other_label} catalogs have inconsistent certificate chains '
            f'(win7_x64 mode={primary.mode}, {other_label} mode={other.mode})'
        )


def stage_driver_certs_from_cat(
    cat_path: Path,
    cert_dir: Path,
    x86_cat_path: Path | None = None,
    extra_cats: list[tuple[str, Path, str]] | None = None,
) -> ValidatedCertChain:
    """Validate x64 (and optional x86 / Win8 / Modern / XP) catalog signatures and stage cert/ per contract.

    Mode 1 (single self-signed end-entity cert):
      cert/WDKTestCert.cer                -> Root & TrustedPublisher
    Mode 2 (multi-cert chain: Root CA [+ Intermediate CA] + Leaf signer):
      cert/root/VAGTestRoot.cer           -> LocalMachine\\Root ONLY
      cert/ca/VAGTestCA_NN.cer (optional) -> LocalMachine\\CA ONLY
      cert/publisher/VAGTestSigner.cer    -> LocalMachine\\TrustedPublisher ONLY
    """
    validated = validate_catalog_file(cat_path, expected_digest_alg='sha1')

    if x86_cat_path is not None:
        validated_x86 = validate_catalog_file(x86_cat_path, expected_digest_alg='sha1')
        _assert_same_cert_chain(validated, validated_x86, 'x86')
        for warn in validated_x86.warnings:
            print(f'[WARN] [x86] {warn}', file=sys.stderr)

    for label, extra_path, expected_digest in (extra_cats or ()):
        strict_digest = label.startswith('vista_')
        validated_extra = validate_catalog_file(
            extra_path,
            expected_digest_alg=expected_digest,
            strict_digest_alg=strict_digest,
        )
        _assert_same_cert_chain(validated, validated_extra, label)
        for warn in validated_extra.warnings:
            print(f'[WARN] [{label}] {warn}', file=sys.stderr)

    for warn in validated.warnings:
        print(f'[WARN] {warn}', file=sys.stderr)

    cert_dir.mkdir(parents=True, exist_ok=True)
    if validated.mode == 'self-signed':
        _write_der_cert_checked(validated.leaf.raw_der, cert_dir / 'WDKTestCert.cer')
    elif validated.mode == 'chain':
        if not validated.roots:
            raise CertValidationError('Validated chain mode missing self-signed Root CA')
        for idx, root in enumerate(validated.roots, start=1):
            name = 'VAGTestRoot.cer' if len(validated.roots) == 1 else f'VAGTestRoot_{idx:02d}.cer'
            _write_der_cert_checked(root.raw_der, cert_dir / 'root' / name)
        for idx, inter in enumerate(validated.intermediates, start=1):
            _write_der_cert_checked(inter.raw_der, cert_dir / 'ca' / f'VAGTestCA_{idx:02d}.cer')
        _write_der_cert_checked(validated.leaf.raw_der, cert_dir / 'publisher' / 'VAGTestSigner.cer')
    else:
        raise CertValidationError(f'Unknown validated certificate mode: {validated.mode!r}')

    return validated


def parse_driver_version(inf_path: Path) -> str:
    text = inf_path.read_text(encoding='ascii', errors='replace')
    m = re.search(r'^DriverVer\s*=\s*(.+)$', text, re.MULTILINE)
    return m.group(1).strip() if m else 'unknown'


def detect_default_agent_version(source: Path) -> str:
    agent_cpp = source / 'tools/WinGuestAgent/vag_agent.cpp'
    if agent_cpp.is_file():
        m = re.search(r'kAgentVersion\s*=\s*"([^"]+)"', agent_cpp.read_text(encoding='utf-8', errors='replace'))
        if m:
            return m.group(1).strip()
    return '1.4'


PEM_CERT_RE = re.compile(
    r'-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----'
)


def stage_root_certs(cert_source: Path, dest_dir: Path) -> int:
    """Stage Root CA certificates (.sst, .cer, .crt, or multi-cert .pem bundle) into dest_dir."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    count = 0
    seen_hashes: set[str] = set()

    def write_der_cert(der: bytes) -> None:
        nonlocal count
        if len(der) < 128 or der[0] != 0x30:
            return
        digest = hashlib.sha256(der).hexdigest()
        if digest in seen_hashes:
            return
        seen_hashes.add(digest)
        count += 1
        out_name = f'root_{count:03d}_{digest[:10]}.cer'
        (dest_dir / out_name).write_bytes(der)

    if cert_source.is_dir():
        for entry in sorted(cert_source.iterdir()):
            if not entry.is_file():
                continue
            low = entry.suffix.lower()
            if low == '.sst':
                shutil.copy2(entry, dest_dir / 'roots.sst')
                count += 1
            elif low in ('.cer', '.crt'):
                shutil.copy2(entry, dest_dir / entry.name)
                count += 1
            elif low == '.pem':
                text = entry.read_text(encoding='ascii', errors='ignore')
                for match in PEM_CERT_RE.finditer(text):
                    try:
                        der = base64.b64decode(match.group(1))
                    except Exception:
                        continue
                    write_der_cert(der)
    elif cert_source.is_file():
        low = cert_source.suffix.lower()
        if low == '.sst':
            shutil.copy2(cert_source, dest_dir / 'roots.sst')
            count += 1
        elif low in ('.cer', '.crt'):
            shutil.copy2(cert_source, dest_dir / cert_source.name)
            count += 1
        else:
            text = cert_source.read_text(encoding='ascii', errors='ignore')
            for match in PEM_CERT_RE.finditer(text):
                try:
                    der = base64.b64decode(match.group(1))
                except Exception:
                    continue
                write_der_cert(der)

    return count


def compute_root_cert_bundle_version(certs_dir: Path) -> str:
    """Compute deterministic 16-char SHA-256 hex digest over all staged Root CA files."""
    if not certs_dir.is_dir():
        return ''
    cert_files = sorted(
        p for p in certs_dir.iterdir()
        if p.is_file() and p.suffix.lower() in ('.sst', '.cer', '.crt')
    )
    if not cert_files:
        return ''
    h = hashlib.sha256()
    for p in cert_files:
        h.update(p.name.encode('utf-8'))
        h.update(b'\0')
        h.update(p.read_bytes())
        h.update(b'\0')
    return h.hexdigest()[:16]


def write_crlf_file(src: Path | None, dst: Path, text: str | None = None) -> None:
    content = src.read_text(encoding='utf-8') if src is not None else (text or '')
    normalized = content.replace('\r\n', '\n').replace('\r', '\n').replace('\n', '\r\n')
    dst.write_bytes(normalized.encode('utf-8'))


def load_expected_winfsp_spec(source: Path) -> dict[str, str]:
    """Read pinned unmodified official WinFsp MSI spec from Source/vendor/upstream-sources.json."""
    upstream_path = source / 'vendor/upstream-sources.json'
    if not upstream_path.is_file():
        raise FileNotFoundError(f'Missing upstream sources manifest: {upstream_path}')
    data = json.loads(upstream_path.read_text(encoding='utf-8'))
    spec = data.get('winfsp_msi')
    if not isinstance(spec, dict):
        raise ValueError(f'Missing "winfsp_msi" entry in {upstream_path}')
    filename = str(spec.get('filename') or '').strip()
    sha256 = str(spec.get('sha256') or '').strip().lower()
    version = str(spec.get('version') or '').strip()
    if not filename or len(sha256) != 64:
        raise ValueError(f'Invalid winfsp_msi spec in {upstream_path}: filename={filename!r}, sha256={sha256!r}')
    return {'filename': filename, 'sha256': sha256, 'version': version}


def verify_winfsp_msi_sha256(msi_path: Path, expected_sha256: str, manifest_sha256: str = '') -> str:
    """Fail-closed SHA-256 check ensuring only unmodified official WinFsp MSI enters ISO."""
    if not msi_path.is_file():
        raise FileNotFoundError(f'WinFsp MSI not found: {msi_path}')
    actual = hashlib.sha256(msi_path.read_bytes()).hexdigest().lower()
    expected = expected_sha256.strip().lower()
    if actual != expected:
        raise ValueError(
            f'WinFsp MSI SHA-256 mismatch for {msi_path}: expected {expected}, got {actual} '
            f'(WinFsp FLOSS compliance requires the unmodified official release MSI)'
        )
    if manifest_sha256 and manifest_sha256.strip().lower() != actual:
        raise ValueError(
            f'WinFsp MSI SHA-256 mismatch vs build-manifest.json: manifest={manifest_sha256}, actual={actual}'
        )
    return actual


def _verify_required_files(pkg_dir: Path, required_files: tuple[str, ...], label: str) -> None:
    for name in required_files:
        p = pkg_dir / name
        if not p.is_file():
            raise FileNotFoundError(f'Missing required {label} driver file: {p}')


def verify_no_proprietary_updates(stage: Path) -> None:
    """Fail-closed check ensuring ZERO proprietary .msu/.cab archives enter VirtualAeroGlassTools.iso."""
    forbidden_updates = [
        p.relative_to(stage).as_posix()
        for p in stage.rglob('*')
        if p.is_file() and p.suffix.lower() in ('.msu', '.cab')
    ]
    if forbidden_updates:
        raise ValueError(
            f'Refusing to package proprietary update archive(s) into VirtualAeroGlassTools.iso '
            f'(WinFsp FLOSS / Microsoft EULA boundary): {", ".join(sorted(forbidden_updates))}'
        )


def main(argv: list[str] | None = None) -> int:
    source = Path(__file__).resolve().parents[1]
    win7_dir = source / 'Build/Win7-Drivers'
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-manifest', type=Path, default=None,
                        help='Path to build-manifest.json produced by build-win7-drivers.ps1 (stages all 7 tracks + agents/Setup)')
    parser.add_argument('--drivers', type=Path, default=None,
                        help='Path to signed pkgNNNNN x64 Win7 driver directory')
    parser.add_argument('--drivers-x86', type=Path, default=None,
                        help='Path to signed pkgNNNNN-x86 x86 Win7 driver directory')
    parser.add_argument('--drivers-vista', type=Path, default=None,
                        help='Path to signed pkgNNNNN-vista x64 Vista WDDM 1.0 driver directory')
    parser.add_argument('--drivers-vista-x86', type=Path, default=None,
                        help='Path to signed pkgNNNNN-vista-x86 x86 Vista WDDM 1.0 driver directory')
    parser.add_argument('--drivers-win8', type=Path, default=None,
                        help='Path to signed pkgNNNNN-win8 x64 Win8.0/8.1 WDDM 1.2/1.3 driver directory')
    parser.add_argument('--drivers-win8-x86', type=Path, default=None,
                        help='Path to signed pkgNNNNN-win8-x86 x86 Win8.0/8.1 WDDM 1.2/1.3 driver directory')
    parser.add_argument('--drivers-modern', type=Path, default=None,
                        help='Path to signed pkgNNNNN-modern x64 Win10+ WDDM 2.x driver directory')
    parser.add_argument('--drivers-modern-x86', type=Path, default=None,
                        help='Path to signed pkgNNNNN-modern-x86 x86 Win10+ WDDM 2.x driver directory')
    parser.add_argument('--drivers-xp-x86', type=Path, default=None,
                        help='Path to XP SP3 x86 2D XDDM driver directory (vagvbe.sys + viogpu_xp.inf)')
    parser.add_argument('--drivers-viofs-win7-x64', type=Path, default=None,
                        help='Path to signed Win7 SP1 x64 viofs driver directory')
    parser.add_argument('--drivers-viofs-win7-x86', type=Path, default=None,
                        help='Path to signed Win7 SP1 x86 viofs driver directory')
    parser.add_argument('--drivers-viofs-modern-x64', type=Path, default=None,
                        help='Path to signed Win8-11 x64 viofs driver directory')
    parser.add_argument('--drivers-viofs-modern-x86', type=Path, default=None,
                        help='Path to signed Win8-11 x86 viofs driver directory')
    parser.add_argument('--virtiofs-x64', type=Path, default=None,
                        help='Path to x64 virtiofs.exe service binary')
    parser.add_argument('--virtiofs-x86', type=Path, default=None,
                        help='Path to x86 virtiofs.exe service binary')
    parser.add_argument('--winfsp-msi', type=Path, default=None,
                        help='Path to unmodified official WinFsp MSI (verified against upstream-sources.json SHA-256)')
    parser.add_argument('--agent', type=Path, default=None,
                        help='Path to x64 vag-agent.exe (defaults to manifest or Source/Build/Win7-Drivers/agent/vag-agent.exe)')
    parser.add_argument('--agent-x86', type=Path, default=None,
                        help='Path to x86 vag-agent-x86.exe (defaults to manifest or Source/Build/Win7-Drivers/agent/vag-agent-x86.exe)')
    parser.add_argument('--setup', type=Path, default=None,
                        help='Path to Setup.exe GUI installer (defaults to manifest or sibling/default Setup.exe if present)')
    parser.add_argument('--agent-version', default=detect_default_agent_version(source),
                        help='Agent semantic version recorded in VERSION.txt')
    parser.add_argument('--version-json-out', type=Path,
                        help='Optional path to write GuestToolsVersion.json metadata alongside the ISO')
    parser.add_argument('--root-certs', type=Path,
                        help='Optional Root CA source (.pem bundle, .sst store, or directory of .cer/.crt/.sst files); defaults to /etc/ssl/cert.pem if present')
    parser.add_argument('--no-root-certs', action='store_true',
                        help='Skip bundling Root CA certificates into certs/')
    parser.add_argument('--output', type=Path, default=win7_dir / 'VirtualAeroGlassTools.iso',
                        help='Output ISO path')
    args = parser.parse_args(argv)

    manifest = load_build_manifest(args.build_manifest) if args.build_manifest is not None else None
    manifest_drivers: dict[str, Path] = manifest['drivers'] if manifest is not None else {}  # type: ignore[assignment]
    manifest_agent: dict[str, Path] = manifest['agent'] if manifest is not None else {}  # type: ignore[assignment]
    manifest_viofs: dict[str, Path] = manifest['viofs'] if manifest is not None else {}  # type: ignore[assignment]
    manifest_virtiofs: dict[str, Path] = manifest['virtiofs'] if manifest is not None else {}  # type: ignore[assignment]
    manifest_winfsp: dict[str, object] | None = manifest['winfsp'] if manifest is not None else None  # type: ignore[assignment]
    manifest_vulkan_loader: dict[str, Path] = manifest.get('vulkan_loader', {}) if manifest is not None else {}  # type: ignore[assignment]

    # When neither --build-manifest nor explicit --drivers is supplied, auto-discover
    # all available tracks from Source/Build/Win7-Drivers/. When --drivers IS supplied
    # without --build-manifest, stay hermetic and only stage sibling tracks explicitly
    # requested via CLI flags (prevents cross-build / cross-cert contamination).
    auto_discover_siblings = (manifest is None and args.drivers is None)

    if args.drivers is not None:
        driver_dir = args.drivers.resolve()
    elif 'win7_x64' in manifest_drivers:
        driver_dir = manifest_drivers['win7_x64']
    else:
        driver_dir = find_latest_driver_pkg(win7_dir, '', REQUIRED_DRIVER_FILES)
    _verify_required_files(driver_dir, REQUIRED_DRIVER_FILES, 'Win7 x64')

    def resolve_optional_track(
        explicit: Path | None,
        manifest_key: str,
        suffix: str,
        required_files: tuple[str, ...],
        label: str,
    ) -> Path | None:
        if explicit is not None:
            resolved = explicit.resolve()
            _verify_required_files(resolved, required_files, label)
            return resolved
        if manifest_key in manifest_drivers:
            resolved = manifest_drivers[manifest_key]
            _verify_required_files(resolved, required_files, label)
            return resolved
        if auto_discover_siblings:
            try:
                return find_latest_driver_pkg(win7_dir, suffix, required_files)
            except FileNotFoundError:
                return None
        return None

    driver_dir_x86 = resolve_optional_track(args.drivers_x86, 'win7_x86', '-x86', REQUIRED_DRIVER_FILES_X86, 'Win7 x86')
    driver_dir_vista = resolve_optional_track(args.drivers_vista, 'vista_x64', '-vista', REQUIRED_DRIVER_FILES, 'Vista x64')
    driver_dir_vista_x86 = resolve_optional_track(args.drivers_vista_x86, 'vista_x86', '-vista-x86', REQUIRED_DRIVER_FILES_X86, 'Vista x86')
    driver_dir_win8 = resolve_optional_track(args.drivers_win8, 'win8_x64', '-win8', REQUIRED_DRIVER_FILES, 'Win8 x64')
    driver_dir_win8_x86 = resolve_optional_track(args.drivers_win8_x86, 'win8_x86', '-win8-x86', REQUIRED_DRIVER_FILES_X86, 'Win8 x86')
    driver_dir_modern = resolve_optional_track(args.drivers_modern, 'modern_x64', '-modern', REQUIRED_DRIVER_FILES, 'Modern x64')
    driver_dir_modern_x86 = resolve_optional_track(args.drivers_modern_x86, 'modern_x86', '-modern-x86', REQUIRED_DRIVER_FILES_X86, 'Modern x86')

    driver_dir_xp_x86: Path | None = None
    if args.drivers_xp_x86 is not None:
        driver_dir_xp_x86 = args.drivers_xp_x86.resolve()
        _verify_required_files(driver_dir_xp_x86, REQUIRED_DRIVER_FILES_XP_X86, 'XP x86')
    elif 'xp_x86' in manifest_drivers:
        driver_dir_xp_x86 = manifest_drivers['xp_x86']
        _verify_required_files(driver_dir_xp_x86, REQUIRED_DRIVER_FILES_XP_X86, 'XP x86')
    elif auto_discover_siblings:
        default_xp_dir = win7_dir / 'xp-x86'
        if default_xp_dir.is_dir() and all((default_xp_dir / f).is_file() for f in REQUIRED_DRIVER_FILES_XP_X86):
            driver_dir_xp_x86 = default_xp_dir.resolve()

    def resolve_optional_viofs(explicit: Path | None, key: str, default_subdir: str, label: str) -> Path | None:
        if explicit is not None:
            p = explicit.resolve()
            _verify_required_files(p, REQUIRED_VIOFS_FILES, label)
            return p
        if key in manifest_viofs:
            p = manifest_viofs[key]
            _verify_required_files(p, REQUIRED_VIOFS_FILES, label)
            return p
        if auto_discover_siblings:
            cand = win7_dir / default_subdir
            if cand.is_dir() and all((cand / f).is_file() for f in REQUIRED_VIOFS_FILES):
                return cand.resolve()
        return None

    viofs_win7_x64 = resolve_optional_viofs(args.drivers_viofs_win7_x64, 'win7_x64', 'viofs-win7-x64', 'VioFS Win7 x64')
    viofs_win7_x86 = resolve_optional_viofs(args.drivers_viofs_win7_x86, 'win7_x86', 'viofs-win7-x86', 'VioFS Win7 x86')
    viofs_modern_x64 = resolve_optional_viofs(args.drivers_viofs_modern_x64, 'modern_x64', 'viofs-modern-x64', 'VioFS Modern x64')
    viofs_modern_x86 = resolve_optional_viofs(args.drivers_viofs_modern_x86, 'modern_x86', 'viofs-modern-x86', 'VioFS Modern x86')

    virtiofs_exe_x64: Path | None = None
    if args.virtiofs_x64 is not None:
        virtiofs_exe_x64 = args.virtiofs_x64.resolve()
        if not virtiofs_exe_x64.is_file():
            raise FileNotFoundError(f'Missing x64 virtiofs.exe: {virtiofs_exe_x64}')
    elif 'x64' in manifest_virtiofs:
        virtiofs_exe_x64 = manifest_virtiofs['x64']
    elif auto_discover_siblings:
        cand = win7_dir / 'virtiofs/virtiofs.exe'
        if cand.is_file():
            virtiofs_exe_x64 = cand.resolve()

    virtiofs_exe_x86: Path | None = None
    if args.virtiofs_x86 is not None:
        virtiofs_exe_x86 = args.virtiofs_x86.resolve()
        if not virtiofs_exe_x86.is_file():
            raise FileNotFoundError(f'Missing x86 virtiofs.exe: {virtiofs_exe_x86}')
    elif 'x86' in manifest_virtiofs:
        virtiofs_exe_x86 = manifest_virtiofs['x86']
    elif auto_discover_siblings:
        cand = win7_dir / 'virtiofs/virtiofs-x86.exe'
        if cand.is_file():
            virtiofs_exe_x86 = cand.resolve()

    winfsp_msi_path: Path | None = None
    winfsp_spec: dict[str, str] | None = None
    winfsp_verified_sha256 = ''
    if args.winfsp_msi is not None:
        winfsp_msi_path = args.winfsp_msi.resolve()
    elif manifest_winfsp is not None:
        winfsp_msi_path = manifest_winfsp['msi']  # type: ignore[assignment]
    elif auto_discover_siblings:
        expected_spec = load_expected_winfsp_spec(source)
        cand = win7_dir / 'redist' / expected_spec['filename']
        if cand.is_file():
            winfsp_msi_path = cand.resolve()

    if winfsp_msi_path is not None:
        winfsp_spec = load_expected_winfsp_spec(source)
        manifest_sha = str(manifest_winfsp.get('sha256') or '') if manifest_winfsp is not None else ''
        winfsp_verified_sha256 = verify_winfsp_msi_sha256(
            winfsp_msi_path, winfsp_spec['sha256'], manifest_sha256=manifest_sha
        )

    vulkan_loader_x64: Path | None = None
    vulkan_loader_x86: Path | None = None
    if 'x64' in manifest_vulkan_loader:
        vulkan_loader_x64 = manifest_vulkan_loader['x64']
    elif auto_discover_siblings:
        cand = win7_dir / 'vulkan-loader/x64/vulkan-1.dll'
        if cand.is_file():
            vulkan_loader_x64 = cand.resolve()
    if 'x86' in manifest_vulkan_loader:
        vulkan_loader_x86 = manifest_vulkan_loader['x86']
    elif auto_discover_siblings:
        cand = win7_dir / 'vulkan-loader/x86/vulkan-1.dll'
        if cand.is_file():
            vulkan_loader_x86 = cand.resolve()

    if args.agent is not None:
        agent_exe = args.agent.resolve()
    elif 'x64' in manifest_agent:
        agent_exe = manifest_agent['x64']
    else:
        agent_exe = (win7_dir / 'agent/vag-agent.exe').resolve()
    if not agent_exe.is_file():
        raise FileNotFoundError(f'Missing Windows x64 Guest Agent executable: {agent_exe}')

    agent_exe_x86: Path | None = None
    if args.agent_x86 is not None:
        agent_exe_x86 = args.agent_x86.resolve()
        if not agent_exe_x86.is_file():
            raise FileNotFoundError(f'Missing Windows x86 Guest Agent executable: {agent_exe_x86}')
    elif 'x86' in manifest_agent:
        agent_exe_x86 = manifest_agent['x86']
    elif args.agent is None:
        default_agent_x86 = (win7_dir / 'agent/vag-agent-x86.exe').resolve()
        if default_agent_x86.is_file():
            agent_exe_x86 = default_agent_x86

    setup_exe: Path | None = None
    if args.setup is not None:
        setup_exe = args.setup.resolve()
        if not setup_exe.is_file():
            raise FileNotFoundError(f'Missing Windows Guest Tools Setup executable: {setup_exe}')
    elif 'setup' in manifest_agent:
        setup_exe = manifest_agent['setup']
    else:
        sibling_setup = (agent_exe.parent / 'Setup.exe').resolve()
        if sibling_setup.is_file():
            setup_exe = sibling_setup
        elif args.agent is None:
            default_setup = (win7_dir / 'agent/Setup.exe').resolve()
            if default_setup.is_file():
                setup_exe = default_setup

    tools_src = source / 'tools/WinGuestTools'
    install_bat = tools_src / 'InstallTools.bat'
    tls_fix_bat = tools_src / 'InstallTLSFix.bat'
    autorun_inf = tools_src / 'autorun.inf'
    readme_txt = tools_src / 'README.txt'
    if not install_bat.is_file() or not readme_txt.is_file():
        raise FileNotFoundError(f'Missing installer scripts in {tools_src}')

    root_cert_source: Path | None = None
    if not args.no_root_certs:
        if args.root_certs:
            root_cert_source = args.root_certs.resolve()
            if not root_cert_source.exists():
                raise FileNotFoundError(f'Root CA source not found: {root_cert_source}')
        elif (tools_src / 'certs').is_dir() and any((tools_src / 'certs').iterdir()):
            root_cert_source = tools_src / 'certs'
        elif Path('/etc/ssl/cert.pem').is_file():
            root_cert_source = Path('/etc/ssl/cert.pem')

    output_iso = args.output.resolve()
    output_iso.parent.mkdir(parents=True, exist_ok=True)

    root_cert_count = 0
    root_cert_bundle_version = ''
    with tempfile.TemporaryDirectory(prefix='vag-tools-iso-') as tmp:
        stage = Path(tmp) / 'VAG_TOOLS'
        (stage / 'drivers/viogpu3d').mkdir(parents=True)
        if driver_dir_x86 is not None:
            (stage / 'drivers/viogpu3d-x86').mkdir(parents=True)
        if driver_dir_vista is not None:
            (stage / 'drivers/vista-x64').mkdir(parents=True)
        if driver_dir_vista_x86 is not None:
            (stage / 'drivers/vista-x86').mkdir(parents=True)
        if driver_dir_win8 is not None:
            (stage / 'drivers/wddm-win8-x64').mkdir(parents=True)
        if driver_dir_win8_x86 is not None:
            (stage / 'drivers/wddm-win8-x86').mkdir(parents=True)
        if driver_dir_modern is not None:
            (stage / 'drivers/wddm-modern-x64').mkdir(parents=True)
        if driver_dir_modern_x86 is not None:
            (stage / 'drivers/wddm-modern-x86').mkdir(parents=True)
        if driver_dir_xp_x86 is not None:
            (stage / 'drivers/xp-x86').mkdir(parents=True)
        (stage / 'agent').mkdir(parents=True)
        (stage / 'cert').mkdir(parents=True)
        (stage / 'tools').mkdir(parents=True)

        for name in REQUIRED_DRIVER_FILES:
            shutil.copy2(driver_dir / name, stage / 'drivers/viogpu3d' / name)
        for name in OPTIONAL_GRAPHICS_ICD_FILES_X64:
            if (driver_dir / name).is_file():
                shutil.copy2(driver_dir / name, stage / 'drivers/viogpu3d' / name)

        if driver_dir_x86 is not None:
            for name in REQUIRED_DRIVER_FILES_X86:
                shutil.copy2(driver_dir_x86 / name, stage / 'drivers/viogpu3d-x86' / name)
            for name in OPTIONAL_GRAPHICS_ICD_FILES_X86:
                if (driver_dir_x86 / name).is_file():
                    shutil.copy2(driver_dir_x86 / name, stage / 'drivers/viogpu3d-x86' / name)

        if driver_dir_vista is not None:
            for name in REQUIRED_DRIVER_FILES:
                shutil.copy2(driver_dir_vista / name, stage / 'drivers/vista-x64' / name)

        if driver_dir_vista_x86 is not None:
            for name in REQUIRED_DRIVER_FILES_X86:
                shutil.copy2(driver_dir_vista_x86 / name, stage / 'drivers/vista-x86' / name)

        if driver_dir_win8 is not None:
            for name in REQUIRED_DRIVER_FILES:
                shutil.copy2(driver_dir_win8 / name, stage / 'drivers/wddm-win8-x64' / name)
            for name in OPTIONAL_GRAPHICS_ICD_FILES_X64:
                if (driver_dir_win8 / name).is_file():
                    shutil.copy2(driver_dir_win8 / name, stage / 'drivers/wddm-win8-x64' / name)

        if driver_dir_win8_x86 is not None:
            for name in REQUIRED_DRIVER_FILES_X86:
                shutil.copy2(driver_dir_win8_x86 / name, stage / 'drivers/wddm-win8-x86' / name)
            for name in OPTIONAL_GRAPHICS_ICD_FILES_X86:
                if (driver_dir_win8_x86 / name).is_file():
                    shutil.copy2(driver_dir_win8_x86 / name, stage / 'drivers/wddm-win8-x86' / name)

        if driver_dir_modern is not None:
            for name in REQUIRED_DRIVER_FILES:
                shutil.copy2(driver_dir_modern / name, stage / 'drivers/wddm-modern-x64' / name)
            for name in OPTIONAL_GRAPHICS_ICD_FILES_X64:
                if (driver_dir_modern / name).is_file():
                    shutil.copy2(driver_dir_modern / name, stage / 'drivers/wddm-modern-x64' / name)

        if driver_dir_modern_x86 is not None:
            for name in REQUIRED_DRIVER_FILES_X86:
                shutil.copy2(driver_dir_modern_x86 / name, stage / 'drivers/wddm-modern-x86' / name)
            for name in OPTIONAL_GRAPHICS_ICD_FILES_X86:
                if (driver_dir_modern_x86 / name).is_file():
                    shutil.copy2(driver_dir_modern_x86 / name, stage / 'drivers/wddm-modern-x86' / name)

        if driver_dir_xp_x86 is not None:
            for entry in sorted(driver_dir_xp_x86.iterdir()):
                if entry.is_file() and entry.suffix.lower() in ('.sys', '.inf', '.cat', '.txt'):
                    shutil.copy2(entry, stage / 'drivers/xp-x86' / entry.name)

        for viofs_dir, rel_dst in (
            (viofs_win7_x64, 'drivers/viofs-win7-x64'),
            (viofs_win7_x86, 'drivers/viofs-win7-x86'),
            (viofs_modern_x64, 'drivers/viofs-modern-x64'),
            (viofs_modern_x86, 'drivers/viofs-modern-x86'),
        ):
            if viofs_dir is not None:
                (stage / rel_dst).mkdir(parents=True, exist_ok=True)
                for name in REQUIRED_VIOFS_FILES:
                    shutil.copy2(viofs_dir / name, stage / rel_dst / name)

        if virtiofs_exe_x64 is not None:
            (stage / 'tools/virtiofs-x64').mkdir(parents=True, exist_ok=True)
            shutil.copy2(virtiofs_exe_x64, stage / 'tools/virtiofs-x64/virtiofs.exe')
        if virtiofs_exe_x86 is not None:
            (stage / 'tools/virtiofs-x86').mkdir(parents=True, exist_ok=True)
            shutil.copy2(virtiofs_exe_x86, stage / 'tools/virtiofs-x86/virtiofs.exe')

        if winfsp_msi_path is not None and winfsp_spec is not None:
            (stage / 'redist').mkdir(parents=True, exist_ok=True)
            shutil.copy2(winfsp_msi_path, stage / 'redist' / winfsp_spec['filename'])

        if vulkan_loader_x64 is not None:
            (stage / 'redist/vulkan/x64').mkdir(parents=True, exist_ok=True)
            shutil.copy2(vulkan_loader_x64, stage / 'redist/vulkan/x64/vulkan-1.dll')
        if vulkan_loader_x86 is not None:
            (stage / 'redist/vulkan/x86').mkdir(parents=True, exist_ok=True)
            shutil.copy2(vulkan_loader_x86, stage / 'redist/vulkan/x86/vulkan-1.dll')

        shutil.copy2(agent_exe, stage / 'agent/vag-agent.exe')
        if agent_exe_x86 is not None:
            shutil.copy2(agent_exe_x86, stage / 'agent/vag-agent-x86.exe')

        if setup_exe is not None:
            shutil.copy2(setup_exe, stage / 'Setup.exe')
            if autorun_inf.is_file():
                write_crlf_file(autorun_inf, stage / 'autorun.inf')

        write_crlf_file(install_bat, stage / 'tools/InstallTools.bat')
        if tls_fix_bat.is_file():
            write_crlf_file(tls_fix_bat, stage / 'tools/InstallTLSFix.bat')
        write_crlf_file(readme_txt, stage / 'README.txt')

        x86_cat = (driver_dir_x86 / 'viogpu3d.cat') if driver_dir_x86 is not None else None
        extra_cats: list[tuple[str, Path, str]] = []
        if driver_dir_vista is not None:
            extra_cats.append(('vista_x64', driver_dir_vista / 'viogpu3d.cat', 'sha1'))
        if driver_dir_vista_x86 is not None:
            extra_cats.append(('vista_x86', driver_dir_vista_x86 / 'viogpu3d.cat', 'sha1'))
        if driver_dir_win8 is not None:
            extra_cats.append(('win8_x64', driver_dir_win8 / 'viogpu3d.cat', 'sha256'))
        if driver_dir_win8_x86 is not None:
            extra_cats.append(('win8_x86', driver_dir_win8_x86 / 'viogpu3d.cat', 'sha256'))
        if driver_dir_modern is not None:
            extra_cats.append(('modern_x64', driver_dir_modern / 'viogpu3d.cat', 'sha256'))
        if driver_dir_modern_x86 is not None:
            extra_cats.append(('modern_x86', driver_dir_modern_x86 / 'viogpu3d.cat', 'sha256'))
        if driver_dir_xp_x86 is not None and (driver_dir_xp_x86 / 'viogpu_xp.cat').is_file():
            extra_cats.append(('xp_x86', driver_dir_xp_x86 / 'viogpu_xp.cat', 'sha1'))
        if viofs_win7_x64 is not None:
            extra_cats.append(('viofs_win7_x64', viofs_win7_x64 / 'viofs.cat', 'sha1'))
        if viofs_win7_x86 is not None:
            extra_cats.append(('viofs_win7_x86', viofs_win7_x86 / 'viofs.cat', 'sha1'))
        if viofs_modern_x64 is not None:
            extra_cats.append(('viofs_modern_x64', viofs_modern_x64 / 'viofs.cat', 'sha256'))
        if viofs_modern_x86 is not None:
            extra_cats.append(('viofs_modern_x86', viofs_modern_x86 / 'viofs.cat', 'sha256'))

        cert_info = stage_driver_certs_from_cat(
            driver_dir / 'viogpu3d.cat',
            stage / 'cert',
            x86_cat_path=x86_cat,
            extra_cats=extra_cats,
        )

        if manifest is not None and args.drivers is None:
            expected_thumb = str(manifest.get('driver_cert_thumbprint') or '')
            if expected_thumb and cert_info.leaf.sha1_thumbprint != expected_thumb:
                raise CertValidationError(
                    f'Catalog signer thumbprint {cert_info.leaf.sha1_thumbprint} does not match '
                    f'build-manifest.json driver_cert_thumbprint {expected_thumb}'
                )

        # Fail closed on any incompatible import / dynamic CRT / wrong-arch / missing-export /
        # unrecognized PE binary staged across Win7, Win8, Modern, XP, VioFS, and tools tracks.
        pe_results = validate_iso_staging_dir(stage)
        for pe_info in pe_results:
            rel_pe = Path(pe_info['path']).relative_to(stage).as_posix()
            for warn in pe_info.get('warnings', ()):
                print(f'[WARN] {rel_pe}: {warn}', file=sys.stderr)

        # Enforce WinFsp FLOSS Condition #3 & Microsoft EULA: ZERO proprietary .msu/.cab in Guest Tools ISO.
        verify_no_proprietary_updates(stage)

        if root_cert_source is not None:
            root_cert_count = stage_root_certs(root_cert_source, stage / 'certs')
            if root_cert_count > 0:
                root_cert_bundle_version = compute_root_cert_bundle_version(stage / 'certs')
                if root_cert_bundle_version:
                    write_crlf_file(None, stage / 'certs/BUNDLE_VERSION.txt', root_cert_bundle_version + '\n')

        driver_ver = parse_driver_version(driver_dir / 'viogpu3d.inf')
        driver_dotted = driver_ver.split(',', 1)[1].strip() if ',' in driver_ver else driver_ver
        version_lines = [
            'Product=Virtual Aero Glass Guest Tools',
            f'DriverPackage={driver_dir.name}',
            f'DriverVer={driver_ver}',
            f'DriverCertMode={cert_info.mode}',
            f'DriverCertThumbprint={cert_info.leaf.sha1_thumbprint}',
            'Agent=vag-agent.exe',
            f'AgentVersion={args.agent_version}',
        ]
        if setup_exe is not None:
            version_lines.append('Setup=Setup.exe')
        version_lines.append('Installer=tools/InstallTools.bat')
        if tls_fix_bat.is_file():
            version_lines.append('TLSFix=tools/InstallTLSFix.bat')
        if root_cert_count > 0:
            version_lines.append(f'RootCertCount={root_cert_count}')
        if root_cert_bundle_version:
            version_lines.append(f'RootCertBundleVersion={root_cert_bundle_version}')
        if driver_dir_x86 is not None:
            driver_ver_x86 = parse_driver_version(driver_dir_x86 / 'viogpu3d.inf')
            version_lines.extend([
                f'DriverPackageX86={driver_dir_x86.name}',
                f'DriverVerX86={driver_ver_x86}',
            ])
        if driver_dir_vista is not None:
            driver_ver_vista = parse_driver_version(driver_dir_vista / 'viogpu3d.inf')
            version_lines.extend([
                f'DriverPackageVista={driver_dir_vista.name}',
                f'DriverVerVista={driver_ver_vista}',
            ])
        if driver_dir_vista_x86 is not None:
            driver_ver_vista_x86 = parse_driver_version(driver_dir_vista_x86 / 'viogpu3d.inf')
            version_lines.extend([
                f'DriverPackageVistaX86={driver_dir_vista_x86.name}',
                f'DriverVerVistaX86={driver_ver_vista_x86}',
            ])
        if driver_dir_win8 is not None:
            driver_ver_win8 = parse_driver_version(driver_dir_win8 / 'viogpu3d.inf')
            version_lines.extend([
                f'DriverPackageWin8={driver_dir_win8.name}',
                f'DriverVerWin8={driver_ver_win8}',
            ])
        if driver_dir_win8_x86 is not None:
            driver_ver_win8_x86 = parse_driver_version(driver_dir_win8_x86 / 'viogpu3d.inf')
            version_lines.extend([
                f'DriverPackageWin8X86={driver_dir_win8_x86.name}',
                f'DriverVerWin8X86={driver_ver_win8_x86}',
            ])
        if driver_dir_modern is not None:
            driver_ver_mod = parse_driver_version(driver_dir_modern / 'viogpu3d.inf')
            version_lines.extend([
                f'DriverPackageModern={driver_dir_modern.name}',
                f'DriverVerModern={driver_ver_mod}',
            ])
        if driver_dir_modern_x86 is not None:
            driver_ver_mod_x86 = parse_driver_version(driver_dir_modern_x86 / 'viogpu3d.inf')
            version_lines.extend([
                f'DriverPackageModernX86={driver_dir_modern_x86.name}',
                f'DriverVerModernX86={driver_ver_mod_x86}',
            ])
        if driver_dir_xp_x86 is not None:
            driver_ver_xp = parse_driver_version(driver_dir_xp_x86 / 'viogpu_xp.inf')
            version_lines.extend([
                'DriverPackageXpX86=xp-x86',
                f'DriverVerXpX86={driver_ver_xp}',
            ])
        if agent_exe_x86 is not None:
            version_lines.append('AgentX86=vag-agent-x86.exe')
        if viofs_win7_x64 is not None:
            version_lines.append(f'DriverVerVioFsWin7X64={parse_driver_version(viofs_win7_x64 / "viofs.inf")}')
        if viofs_win7_x86 is not None:
            version_lines.append(f'DriverVerVioFsWin7X86={parse_driver_version(viofs_win7_x86 / "viofs.inf")}')
        if viofs_modern_x64 is not None:
            version_lines.append(f'DriverVerVioFsModernX64={parse_driver_version(viofs_modern_x64 / "viofs.inf")}')
        if viofs_modern_x86 is not None:
            version_lines.append(f'DriverVerVioFsModernX86={parse_driver_version(viofs_modern_x86 / "viofs.inf")}')
        if virtiofs_exe_x64 is not None:
            version_lines.append('VirtioFsSvcX64=tools/virtiofs-x64/virtiofs.exe')
        if virtiofs_exe_x86 is not None:
            version_lines.append('VirtioFsSvcX86=tools/virtiofs-x86/virtiofs.exe')
        if winfsp_msi_path is not None and winfsp_spec is not None:
            version_lines.extend([
                f'WinFspMsi=redist/{winfsp_spec["filename"]}',
                f'WinFspVersion={winfsp_spec["version"]}',
                f'WinFspSha256={winfsp_verified_sha256}',
            ])
        write_crlf_file(None, stage / 'VERSION.txt', '\n'.join(version_lines) + '\n')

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

    if args.version_json_out:
        meta = {
            'product': 'Virtual Aero Glass Guest Tools',
            'driver_package': driver_dir.name,
            'driver_ver': driver_ver,
            'driver_version': driver_dotted,
            'driver_cert_mode': cert_info.mode,
            'driver_cert_thumbprint': cert_info.leaf.sha1_thumbprint,
            'agent_version': args.agent_version,
            'root_cert_count': root_cert_count,
            'root_cert_bundle_version': root_cert_bundle_version,
        }
        vjson = args.version_json_out.resolve()
        vjson.parent.mkdir(parents=True, exist_ok=True)
        vjson.write_text(json.dumps(meta, indent=2) + '\n', encoding='utf-8')

    print(
        f'Built Guest Tools ISO ({driver_dir.name}, '
        f'vista64={"yes" if driver_dir_vista else "no"}, '
        f'vista86={"yes" if driver_dir_vista_x86 else "no"}, '
        f'win8_64={"yes" if driver_dir_win8 else "no"}, '
        f'win8_86={"yes" if driver_dir_win8_x86 else "no"}, '
        f'modern64={"yes" if driver_dir_modern else "no"}, '
        f'modern86={"yes" if driver_dir_modern_x86 else "no"}, xp86={"yes" if driver_dir_xp_x86 else "no"}, '
        f'viofs={"yes" if (viofs_win7_x64 and viofs_modern_x64) else "no"}, '
        f'winfsp={"yes" if winfsp_msi_path else "no"}, '
        f'setup={"yes" if setup_exe else "no"}, '
        f'driver_cert={cert_info.mode}:{cert_info.leaf.sha1_thumbprint[:12]}, '
        f'certs={root_cert_count}, bundle={root_cert_bundle_version or "none"}): '
        f'{output_iso} ({output_iso.stat().st_size} bytes)'
    )
    return 0


if __name__ == '__main__':
    sys.exit(main())
