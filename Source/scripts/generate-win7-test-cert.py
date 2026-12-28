#!/usr/bin/env python3
"""Generate a Windows 7 SP1-compliant driver test-signing certificate and PFX.

Prevents the OpenSSL v3_ca pitfall (Basic Constraints CA:TRUE without
keyCertSign, which causes 0x80096019 TRUST_E_BASIC_CONSTRAINTS on Windows 7
SP1 SetupAPI/Authenticode) by writing an explicit minimal OpenSSL config and
validating every generated certificate with win7_cert_validation.py.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from win7_cert_validation import validate_cert_files


SELF_SIGNED_CONF = """\
[req]
distinguished_name = dn
x509_extensions = v3_codesign
prompt = no

[dn]
CN = {cn}

[v3_codesign]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = codeSigning
subjectKeyIdentifier = hash
"""

ROOT_CA_CONF = """\
[req]
distinguished_name = dn
x509_extensions = v3_root_ca
prompt = no

[dn]
CN = {cn}

[v3_root_ca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
"""

LEAF_REQ_CONF = """\
[req]
distinguished_name = dn
prompt = no

[dn]
CN = {cn}
"""

LEAF_EXT_CONF = """\
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = codeSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
"""


def _sanitize_cn(cn: str) -> str:
    cleaned = cn.strip()
    if not cleaned or any(ch in cleaned for ch in ('\r', '\n')):
        raise ValueError(f'Invalid CN value: {cn!r}')
    return cleaned


def _run_openssl(openssl_bin: str, args: list[str], *, env: dict[str, str] | None = None) -> None:
    res = subprocess.run([openssl_bin, *args], capture_output=True, text=True, env=env)
    if res.returncode != 0:
        detail = (res.stderr or res.stdout).strip()
        raise RuntimeError(f'openssl {args[0]} failed (rc={res.returncode}): {detail}')


def generate_win7_test_cert(
    *,
    pfx_out: Path,
    cer_out: Path | None = None,
    root_cer_out: Path | None = None,
    cn: str = 'Virtual Aero Glass Test Signing',
    root_cn: str = '',
    mode: str = 'self-signed',
    hash_alg: str = 'sha1',
    days: int = 3650,
    key_bits: int = 2048,
    friendly_name: str = 'Virtual Aero Glass Win7 Test Signing',
    password: str = '',
    openssl_bin: str | None = None,
) -> dict[str, str]:
    openssl = openssl_bin or shutil.which('openssl')
    if not openssl:
        raise RuntimeError('openssl executable not found on PATH')

    cn = _sanitize_cn(cn)
    if hash_alg not in ('sha1', 'sha256'):
        raise ValueError(f'Unsupported hash algorithm: {hash_alg!r}')
    if mode not in ('self-signed', 'chain'):
        raise ValueError(f'Unsupported certificate mode: {mode!r}')

    with tempfile.TemporaryDirectory(prefix='vag-win7-cert-') as tmp:
        td = Path(tmp)
        env = os.environ.copy()
        env['VAG_PFX_PASS'] = password

        if mode == 'self-signed':
            conf = td / 'self.cnf'
            key_path = td / 'signer.key'
            crt_path = td / 'signer.crt'
            conf.write_text(SELF_SIGNED_CONF.format(cn=cn), encoding='utf-8')
            _run_openssl(openssl, [
                'req', '-x509',
                '-newkey', f'rsa:{key_bits}', '-nodes',
                f'-{hash_alg}',
                '-days', str(days),
                '-config', str(conf),
                '-keyout', str(key_path),
                '-out', str(crt_path),
            ])
            validated = validate_cert_files([crt_path])
            pfx_args = [
                'pkcs12', '-export',
                '-out', str(td / 'out.pfx'),
                '-inkey', str(key_path),
                '-in', str(crt_path),
                '-name', friendly_name,
                '-certpbe', 'PBE-SHA1-3DES',
                '-keypbe', 'PBE-SHA1-3DES',
                '-macalg', 'sha1',
                '-passout', 'env:VAG_PFX_PASS',
            ]
            _run_openssl(openssl, pfx_args, env=env)
        else:
            rca_cn = _sanitize_cn(root_cn or f'{cn} Root CA')
            if rca_cn == cn:
                raise ValueError('Root CA CN must differ from leaf signer CN in chain mode')
            root_conf = td / 'root.cnf'
            root_key = td / 'root.key'
            root_crt = td / 'root.crt'
            leaf_conf = td / 'leaf.cnf'
            leaf_ext = td / 'leaf.ext'
            leaf_key = td / 'leaf.key'
            leaf_csr = td / 'leaf.csr'
            leaf_crt = td / 'leaf.crt'

            root_conf.write_text(ROOT_CA_CONF.format(cn=rca_cn), encoding='utf-8')
            _run_openssl(openssl, [
                'req', '-x509',
                '-newkey', f'rsa:{key_bits}', '-nodes',
                f'-{hash_alg}',
                '-days', str(days),
                '-config', str(root_conf),
                '-keyout', str(root_key),
                '-out', str(root_crt),
            ])

            leaf_conf.write_text(LEAF_REQ_CONF.format(cn=cn), encoding='utf-8')
            leaf_ext.write_text(LEAF_EXT_CONF, encoding='utf-8')
            _run_openssl(openssl, [
                'req', '-new',
                '-newkey', f'rsa:{key_bits}', '-nodes',
                '-config', str(leaf_conf),
                '-keyout', str(leaf_key),
                '-out', str(leaf_csr),
            ])
            _run_openssl(openssl, [
                'x509', '-req',
                f'-{hash_alg}',
                '-in', str(leaf_csr),
                '-CA', str(root_crt),
                '-CAkey', str(root_key),
                '-CAcreateserial',
                '-days', str(days),
                '-extfile', str(leaf_ext),
                '-out', str(leaf_crt),
            ])

            validated = validate_cert_files([leaf_crt, root_crt])
            pfx_args = [
                'pkcs12', '-export',
                '-out', str(td / 'out.pfx'),
                '-inkey', str(leaf_key),
                '-in', str(leaf_crt),
                '-certfile', str(root_crt),
                '-name', friendly_name,
                '-certpbe', 'PBE-SHA1-3DES',
                '-keypbe', 'PBE-SHA1-3DES',
                '-macalg', 'sha1',
                '-passout', 'env:VAG_PFX_PASS',
            ]
            _run_openssl(openssl, pfx_args, env=env)

        pfx_bytes = (td / 'out.pfx').read_bytes()
        pfx_out.parent.mkdir(parents=True, exist_ok=True)
        pfx_out.write_bytes(pfx_bytes)
        os.chmod(pfx_out, 0o600)

        if cer_out is not None:
            cer_out.parent.mkdir(parents=True, exist_ok=True)
            cer_out.write_bytes(validated.leaf.raw_der)

        if root_cer_out is not None and validated.roots:
            root_cer_out.parent.mkdir(parents=True, exist_ok=True)
            root_cer_out.write_bytes(validated.roots[0].raw_der)

    result = {
        'mode': validated.mode,
        'subject': validated.leaf.subject_summary,
        'sha1': validated.leaf.sha1_thumbprint,
        'sigalg': validated.leaf.signature_alg_name,
        'pfx': str(pfx_out),
    }
    if validated.roots:
        result['root_subject'] = validated.roots[0].subject_summary
        result['root_sha1'] = validated.roots[0].sha1_thumbprint
    for w in validated.warnings:
        print(f'[WARN] {w}', file=sys.stderr)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pfx-out', type=Path, required=True, help='Output PKCS#12 (.pfx) path')
    parser.add_argument('--cer-out', type=Path, help='Optional output DER leaf certificate (.cer)')
    parser.add_argument('--root-cer-out', type=Path, help='Optional output DER Root CA (.cer, chain mode)')
    parser.add_argument('--base64-out', type=Path, help='Optional single-line base64 output for WIN7_TEST_CERT_PFX_B64')
    parser.add_argument('--cn', default='Virtual Aero Glass Test Signing', help='Signer Common Name (CN)')
    parser.add_argument('--root-cn', default='', help='Root CA Common Name (chain mode only)')
    parser.add_argument('--mode', choices=('self-signed', 'chain'), default='self-signed',
                        help='Certificate architecture (default: self-signed)')
    parser.add_argument('--hash', dest='hash_alg', choices=('sha1', 'sha256'), default='sha1',
                        help='Certificate signature digest (default: sha1 for stock Win7 SP1 compatibility)')
    parser.add_argument('--days', type=int, default=3650, help='Validity period in days (default: 3650)')
    parser.add_argument('--key-bits', type=int, default=2048, help='RSA key size in bits (default: 2048)')
    parser.add_argument('--friendly-name', default='Virtual Aero Glass Win7 Test Signing',
                        help='Friendly name stored inside the PFX')
    parser.add_argument('--password-env', default='',
                        help='Environment variable name holding the PFX export password')
    parser.add_argument('--allow-empty-password', action='store_true',
                        help='Allow empty PFX password without interactive prompt (for tests only)')
    args = parser.parse_args()

    if args.password_env:
        if args.password_env not in os.environ:
            print(f'ERROR: Environment variable {args.password_env} is not set.', file=sys.stderr)
            return 2
        password = os.environ[args.password_env]
    elif args.allow_empty_password:
        password = ''
    else:
        password = getpass.getpass('Enter PFX export password: ')
        confirm = getpass.getpass('Confirm PFX export password: ')
        if password != confirm:
            print('ERROR: Passwords do not match.', file=sys.stderr)
            return 2
        if not password:
            print('ERROR: Empty password rejected (pass --allow-empty-password to override).', file=sys.stderr)
            return 2

    info = generate_win7_test_cert(
        pfx_out=args.pfx_out.resolve(),
        cer_out=args.cer_out.resolve() if args.cer_out else None,
        root_cer_out=args.root_cer_out.resolve() if args.root_cer_out else None,
        cn=args.cn,
        root_cn=args.root_cn,
        mode=args.mode,
        hash_alg=args.hash_alg,
        days=args.days,
        key_bits=args.key_bits,
        friendly_name=args.friendly_name,
        password=password,
    )

    if args.base64_out:
        b64 = base64.b64encode(args.pfx_out.resolve().read_bytes()).decode('ascii')
        args.base64_out.parent.mkdir(parents=True, exist_ok=True)
        args.base64_out.write_text(b64 + '\n', encoding='ascii')
        os.chmod(args.base64_out, 0o600)

    print(
        f'Generated and validated Win7 test cert ({info["mode"]}): '
        f'subject="{info["subject"]}" sha1={info["sha1"]} sigalg={info["sigalg"]}'
    )
    if 'root_sha1' in info:
        print(f'  Root CA: subject="{info["root_subject"]}" sha1={info["root_sha1"]}')
    print(f'  PFX: {info["pfx"]}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
