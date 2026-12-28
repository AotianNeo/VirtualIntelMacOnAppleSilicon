#!/usr/bin/env python3
"""Automated tests for Windows 7 driver signing cert generation, validation, and ISO staging."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

SCRIPT_DIR = Path(__file__).resolve().parents[1] / 'scripts'
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from win7_cert_validation import (
    CertValidationError,
    parse_certs_from_pem_or_der,
    parse_pkcs7_signed_data,
    validate_catalog_file,
    validate_cert_files,
)


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


GEN_MOD = _load_module('generate_win7_test_cert', SCRIPT_DIR / 'generate-win7-test-cert.py')
ISO_MOD = _load_module('build_win7_guest_tools_iso', SCRIPT_DIR / 'build-win7-guest-tools-iso.py')
PE_TEST_MOD = _load_module('test_win7_pe_imports', Path(__file__).resolve().parent / 'test_win7_pe_imports.py')


def _openssl(*args: str, env: dict[str, str] | None = None, bin_path: str = 'openssl') -> None:
    res = subprocess.run([bin_path, *args], capture_output=True, text=True, env=env)
    if res.returncode != 0:
        raise RuntimeError(f'{bin_path} {args[0]} failed: {res.stderr or res.stdout}')


def _make_self_signed(
    td: Path,
    name: str,
    *,
    cn: str = 'Test Signer',
    extensions: str,
    hash_alg: str = 'sha1',
    days: int = 365,
) -> tuple[Path, Path]:
    conf = td / f'{name}.cnf'
    key = td / f'{name}.key'
    crt = td / f'{name}.crt'
    ext_section = f'\n[v3_ext]\n{extensions}\n' if extensions.strip() else '\n[v3_ext]\n'
    conf.write_text(
        f'[req]\ndistinguished_name = dn\n'
        + ('x509_extensions = v3_ext\n' if extensions.strip() else '')
        + f'prompt = no\n\n[dn]\nCN = {cn}\n'
        + ext_section,
        encoding='utf-8',
    )
    _openssl(
        'req', '-x509', '-newkey', 'rsa:2048', '-nodes', f'-{hash_alg}',
        '-days', str(days), '-config', str(conf),
        '-keyout', str(key), '-out', str(crt),
    )
    return key, crt


def _sign_child(
    td: Path,
    name: str,
    *,
    cn: str,
    ca_key: Path,
    ca_crt: Path,
    extensions: str,
    hash_alg: str = 'sha1',
    days: int = 365,
) -> tuple[Path, Path]:
    req_conf = td / f'{name}.req.cnf'
    ext_conf = td / f'{name}.ext.cnf'
    key = td / f'{name}.key'
    csr = td / f'{name}.csr'
    crt = td / f'{name}.crt'
    req_conf.write_text(f'[req]\ndistinguished_name = dn\nprompt = no\n\n[dn]\nCN = {cn}\n', encoding='utf-8')
    ext_conf.write_text(extensions + '\n', encoding='utf-8')
    _openssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-config', str(req_conf), '-keyout', str(key), '-out', str(csr))
    _openssl(
        'x509', '-req', f'-{hash_alg}', '-in', str(csr),
        '-CA', str(ca_crt), '-CAkey', str(ca_key), '-CAcreateserial',
        '-days', str(days), '-extfile', str(ext_conf), '-out', str(crt),
    )
    return key, crt


def _make_fake_cat(
    td: Path,
    name: str,
    *,
    signer_key: Path,
    signer_crt: Path,
    extra_certs: list[Path] | None = None,
    md: str = 'sha1',
) -> Path:
    payload = td / f'{name}.bin'
    payload.write_bytes(b'fake-win7-catalog-payload-' + name.encode('ascii'))
    cat = td / f'{name}.cat'
    cmd = [
        'cms', '-sign', '-binary', '-nodetach',
        '-in', str(payload),
        '-signer', str(signer_crt),
        '-inkey', str(signer_key),
        '-md', md,
        '-outform', 'DER',
        '-out', str(cat),
    ]
    if extra_certs:
        bundle = td / f'{name}.chain.pem'
        bundle.write_text(''.join(p.read_text(encoding='ascii') for p in extra_certs), encoding='ascii')
        cmd += ['-certfile', str(bundle)]
    _openssl(*cmd)
    return cat


class Win7DriverSigningTests(unittest.TestCase):
    def test_rejects_issue_21_ca_true_without_keycertsign(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            # Exact Issue #21 profile from old docs/CI-SIGNING.md Option B
            key, crt = _make_self_signed(
                td, 'issue21',
                cn='Virtual Aero Glass Test Signing',
                extensions=(
                    'basicConstraints = critical, CA:TRUE\n'
                    'keyUsage = critical, digitalSignature\n'
                    'extendedKeyUsage = codeSigning\n'
                    'subjectKeyIdentifier = hash\n'
                ),
                hash_alg='sha256',
            )
            cat = _make_fake_cat(td, 'issue21', signer_key=key, signer_crt=crt)
            with self.assertRaises(CertValidationError) as ctx:
                validate_catalog_file(cat)
            msg = str(ctx.exception)
            self.assertIn('CA:TRUE', msg)
            self.assertIn('keyCertSign', msg)
            self.assertIn('0x80096019', msg)

    def test_rejects_ca_true_leaf_even_with_keycertsign(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            key, crt = _make_self_signed(
                td, 'ca_leaf',
                cn='Virtual Aero Glass Win7 Test',
                extensions=(
                    'basicConstraints = critical, CA:TRUE\n'
                    'keyUsage = critical, digitalSignature, keyCertSign\n'
                    'extendedKeyUsage = codeSigning\n'
                ),
            )
            cat = _make_fake_cat(td, 'ca_leaf', signer_key=key, signer_crt=crt)
            with self.assertRaises(CertValidationError) as ctx:
                validate_catalog_file(cat)
            self.assertIn('CA:TRUE', str(ctx.exception))

    def test_accepts_compliant_self_signed_ca_false_and_stages_mode1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            key, crt = _make_self_signed(
                td, 'good',
                cn='Virtual Aero Glass Test Signing',
                extensions=(
                    'basicConstraints = critical, CA:FALSE\n'
                    'keyUsage = critical, digitalSignature\n'
                    'extendedKeyUsage = codeSigning\n'
                    'subjectKeyIdentifier = hash\n'
                ),
                hash_alg='sha1',
            )
            cat = _make_fake_cat(td, 'good', signer_key=key, signer_crt=crt, md='sha1')
            res = validate_catalog_file(cat)
            self.assertEqual(res.mode, 'self-signed')
            self.assertEqual(res.warnings, ())
            self.assertEqual(res.catalog_digest_alg, 'sha1')
            self.assertEqual(res.leaf.signature_alg_name, 'sha1WithRSAEncryption')

            cert_dir = td / 'iso_cert'
            ISO_MOD.stage_driver_certs_from_cat(cat, cert_dir, x86_cat_path=cat)
            self.assertTrue((cert_dir / 'WDKTestCert.cer').is_file())
            self.assertFalse((cert_dir / 'root').exists())
            self.assertFalse((cert_dir / 'publisher').exists())
            self.assertEqual((cert_dir / 'WDKTestCert.cer').read_bytes(), res.leaf.raw_der)

    def test_accepts_legacy_wdk_test_cert_profile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            # Matches real WDKTestCert: NO Basic Constraints, non-critical keyEncipherment+dataEncipherment, codeSigning
            key, crt = _make_self_signed(
                td, 'wdk',
                cn='WDKTestCert dev,134396852383809230',
                extensions=(
                    'keyUsage = keyEncipherment, dataEncipherment\n'
                    'extendedKeyUsage = codeSigning\n'
                ),
                hash_alg='sha1',
            )
            cat = _make_fake_cat(td, 'wdk', signer_key=key, signer_crt=crt, md='sha1')
            res = validate_catalog_file(cat)
            self.assertEqual(res.mode, 'self-signed')
            self.assertEqual(res.warnings, ())
            self.assertIsNone(res.leaf.basic_constraints)

    def test_warns_on_sha256_valid_cert(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            key, crt = _make_self_signed(
                td, 'sha256_valid',
                extensions=(
                    'basicConstraints = critical, CA:FALSE\n'
                    'keyUsage = critical, digitalSignature\n'
                    'extendedKeyUsage = codeSigning\n'
                ),
                hash_alg='sha256',
            )
            cat = _make_fake_cat(td, 'sha256_valid', signer_key=key, signer_crt=crt, md='sha1')
            res = validate_catalog_file(cat)
            self.assertEqual(res.mode, 'self-signed')
            self.assertTrue(any('KB4474419' in w for w in res.warnings))

    def test_rejects_critical_ku_missing_digitalsig(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            _, crt = _make_self_signed(
                td, 'bad_ku',
                extensions=(
                    'basicConstraints = critical, CA:FALSE\n'
                    'keyUsage = critical, keyEncipherment\n'
                    'extendedKeyUsage = codeSigning\n'
                ),
            )
            with self.assertRaises(CertValidationError) as ctx:
                validate_cert_files([crt])
            self.assertIn('digitalSignature', str(ctx.exception))

    def test_rejects_leaf_with_keycertsign_even_ca_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            _, crt = _make_self_signed(
                td, 'leaf_kcs',
                extensions=(
                    'basicConstraints = critical, CA:FALSE\n'
                    'keyUsage = critical, digitalSignature, keyCertSign\n'
                    'extendedKeyUsage = codeSigning\n'
                ),
            )
            with self.assertRaises(CertValidationError) as ctx:
                validate_cert_files([crt])
            self.assertIn('keyCertSign', str(ctx.exception))

    def test_rejects_missing_code_signing_eku(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            _, crt = _make_self_signed(
                td, 'no_eku',
                extensions=(
                    'basicConstraints = critical, CA:FALSE\n'
                    'keyUsage = critical, digitalSignature\n'
                    'extendedKeyUsage = serverAuth\n'
                ),
            )
            with self.assertRaises(CertValidationError) as ctx:
                validate_cert_files([crt])
            self.assertIn('1.3.6.1.5.5.7.3.3', str(ctx.exception))

    def test_rejects_expired_and_not_yet_valid_certs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            _, crt = _make_self_signed(
                td, 'time_check',
                extensions=(
                    'basicConstraints = critical, CA:FALSE\n'
                    'keyUsage = critical, digitalSignature\n'
                    'extendedKeyUsage = codeSigning\n'
                ),
                days=30,
            )
            future = datetime.now(timezone.utc) + timedelta(days=90)
            past = datetime.now(timezone.utc) - timedelta(days=90)
            with self.assertRaises(CertValidationError) as ctx_exp:
                validate_cert_files([crt], now=future)
            self.assertIn('expired', str(ctx_exp.exception))
            with self.assertRaises(CertValidationError) as ctx_early:
                validate_cert_files([crt], now=past)
            self.assertIn('not valid until', str(ctx_early.exception))

    def test_accepts_2tier_chain_regardless_of_pkcs7_cert_order_and_stages_mode2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            # Pick CNs to exercise non-trivial DER SET ordering in PKCS#7 certificates
            rkey, rcrt = _make_self_signed(
                td, 'root',
                cn='AAA Virtual Aero Glass Test Root CA',
                extensions=(
                    'basicConstraints = critical, CA:TRUE, pathlen:0\n'
                    'keyUsage = critical, keyCertSign, cRLSign\n'
                    'subjectKeyIdentifier = hash\n'
                ),
                hash_alg='sha1',
            )
            lkey, lcrt = _sign_child(
                td, 'leaf',
                cn='ZZZ Virtual Aero Glass Test Signer',
                ca_key=rkey, ca_crt=rcrt,
                extensions=(
                    'basicConstraints = critical, CA:FALSE\n'
                    'keyUsage = critical, digitalSignature\n'
                    'extendedKeyUsage = codeSigning\n'
                    'subjectKeyIdentifier = hash\n'
                    'authorityKeyIdentifier = keyid:always,issuer\n'
                ),
                hash_alg='sha1',
            )
            cat = _make_fake_cat(td, 'chain2', signer_key=lkey, signer_crt=lcrt, extra_certs=[rcrt], md='sha1')
            p7 = parse_pkcs7_signed_data(cat.read_bytes())
            self.assertEqual(len(p7.certificates), 2)

            res = validate_catalog_file(cat)
            self.assertEqual(res.mode, 'chain')
            self.assertIn('ZZZ Virtual Aero Glass Test Signer', res.leaf.subject_summary)
            self.assertEqual(len(res.roots), 1)
            self.assertIn('AAA Virtual Aero Glass Test Root CA', res.roots[0].subject_summary)
            self.assertEqual(len(res.intermediates), 0)

            cert_dir = td / 'iso_cert'
            ISO_MOD.stage_driver_certs_from_cat(cat, cert_dir, x86_cat_path=cat)
            self.assertFalse((cert_dir / 'WDKTestCert.cer').exists())
            self.assertTrue((cert_dir / 'root' / 'VAGTestRoot.cer').is_file())
            self.assertTrue((cert_dir / 'publisher' / 'VAGTestSigner.cer').is_file())
            self.assertFalse((cert_dir / 'ca').exists())
            self.assertEqual((cert_dir / 'root' / 'VAGTestRoot.cer').read_bytes(), res.roots[0].raw_der)
            self.assertEqual((cert_dir / 'publisher' / 'VAGTestSigner.cer').read_bytes(), res.leaf.raw_der)

    def test_accepts_3tier_chain_and_stages_ca_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            rkey, rcrt = _make_self_signed(
                td, 'root3',
                cn='VAG Root CA',
                extensions=(
                    'basicConstraints = critical, CA:TRUE, pathlen:1\n'
                    'keyUsage = critical, keyCertSign, cRLSign\n'
                    'subjectKeyIdentifier = hash\n'
                ),
            )
            ikey, icrt = _sign_child(
                td, 'inter3',
                cn='VAG Intermediate CA',
                ca_key=rkey, ca_crt=rcrt,
                extensions=(
                    'basicConstraints = critical, CA:TRUE, pathlen:0\n'
                    'keyUsage = critical, keyCertSign, cRLSign\n'
                    'subjectKeyIdentifier = hash\n'
                    'authorityKeyIdentifier = keyid:always,issuer\n'
                ),
            )
            lkey, lcrt = _sign_child(
                td, 'leaf3',
                cn='VAG Leaf Signer',
                ca_key=ikey, ca_crt=icrt,
                extensions=(
                    'basicConstraints = critical, CA:FALSE\n'
                    'keyUsage = critical, digitalSignature\n'
                    'extendedKeyUsage = codeSigning\n'
                    'subjectKeyIdentifier = hash\n'
                    'authorityKeyIdentifier = keyid:always,issuer\n'
                ),
            )
            cat = _make_fake_cat(td, 'chain3', signer_key=lkey, signer_crt=lcrt, extra_certs=[icrt, rcrt])
            cert_dir = td / 'iso_cert'
            res = ISO_MOD.stage_driver_certs_from_cat(cat, cert_dir)
            self.assertEqual(res.mode, 'chain')
            self.assertEqual(len(res.intermediates), 1)
            self.assertTrue((cert_dir / 'root' / 'VAGTestRoot.cer').is_file())
            self.assertTrue((cert_dir / 'ca' / 'VAGTestCA_01.cer').is_file())
            self.assertTrue((cert_dir / 'publisher' / 'VAGTestSigner.cer').is_file())
            self.assertFalse((cert_dir / 'WDKTestCert.cer').exists())

    def test_rejects_broken_2tier_chains(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            rkey, rcrt = _make_self_signed(
                td, 'root_ok',
                cn='VAG Root',
                extensions='basicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\n',
            )
            lkey, lcrt = _sign_child(
                td, 'leaf_orphan',
                cn='VAG Leaf',
                ca_key=rkey, ca_crt=rcrt,
                extensions='basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = codeSigning\n',
            )
            # 1. Missing root CA in .cat
            cat_missing = _make_fake_cat(td, 'missing_root', signer_key=lkey, signer_crt=lcrt)
            with self.assertRaises(CertValidationError) as ctx1:
                validate_catalog_file(cat_missing)
            self.assertIn('missing issuing CA', str(ctx1.exception))

            # 2. Root CA with CA:TRUE but missing keyCertSign
            brkey, brcrt = _make_self_signed(
                td, 'root_nokcs',
                cn='Bad Root No KCS',
                extensions='basicConstraints = critical, CA:TRUE\nkeyUsage = critical, digitalSignature\n',
            )
            blkey, blcrt = _sign_child(
                td, 'leaf_nokcs',
                cn='Leaf Under Bad Root',
                ca_key=brkey, ca_crt=brcrt,
                extensions='basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = codeSigning\n',
            )
            cat_nokcs = _make_fake_cat(td, 'bad_root_nokcs', signer_key=blkey, signer_crt=blcrt, extra_certs=[brcrt])
            with self.assertRaises(CertValidationError) as ctx2:
                validate_catalog_file(cat_nokcs)
            self.assertIn('keyCertSign', str(ctx2.exception))

            # 3. Root CA excluding codeSigning in EKU
            erkey, ercrt = _make_self_signed(
                td, 'root_bad_eku',
                cn='Bad Root EKU',
                extensions=(
                    'basicConstraints = critical, CA:TRUE\n'
                    'keyUsage = critical, keyCertSign, cRLSign\n'
                    'extendedKeyUsage = serverAuth\n'
                ),
            )
            elkey, elcrt = _sign_child(
                td, 'leaf_bad_eku',
                cn='Leaf Under EKU Root',
                ca_key=erkey, ca_crt=ercrt,
                extensions='basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = codeSigning\n',
            )
            with self.assertRaises(CertValidationError) as ctx3:
                validate_cert_files([elcrt, ercrt], verify_chain_crypto=False)
            self.assertIn('excludes Code Signing', str(ctx3.exception))

            # 4. PathLen=0 violated by intermediate CA
            ik, ic = _sign_child(
                td, 'inter_viol',
                cn='Disallowed Inter CA',
                ca_key=rkey, ca_crt=rcrt,
                extensions='basicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign, cRLSign\n',
            )
            lk2, lc2 = _sign_child(
                td, 'leaf_viol',
                cn='Leaf Below Pathlen Violation',
                ca_key=ik, ca_crt=ic,
                extensions='basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = codeSigning\n',
            )
            with self.assertRaises(CertValidationError) as ctx4:
                validate_cert_files([lc2, ic, rcrt], verify_chain_crypto=False)
            self.assertIn('pathLenConstraint', str(ctx4.exception))

    def test_rejects_x64_x86_signer_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            k1, c1 = _make_self_signed(
                td, 's1', cn='Signer One',
                extensions='basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = codeSigning\n',
            )
            k2, c2 = _make_self_signed(
                td, 's2', cn='Signer Two',
                extensions='basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = codeSigning\n',
            )
            cat64 = _make_fake_cat(td, 'x64', signer_key=k1, signer_crt=c1)
            cat86 = _make_fake_cat(td, 'x86', signer_key=k2, signer_crt=c2)
            with self.assertRaises(CertValidationError) as ctx:
                ISO_MOD.stage_driver_certs_from_cat(cat64, td / 'cert', x86_cat_path=cat86)
            self.assertIn('different certificates', str(ctx.exception))

    def test_rejects_unsigned_catalog(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            # Build a PKCS#7 certs-only SignedData (no SignerInfo)
            _, crt = _make_self_signed(
                td, 'only',
                extensions='basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = codeSigning\n',
            )
            unsigned_cat = td / 'unsigned.cat'
            _openssl('crl2pkcs7', '-nocrl', '-certfile', str(crt), '-outform', 'DER', '-out', str(unsigned_cat))
            with self.assertRaises(CertValidationError) as ctx:
                validate_catalog_file(unsigned_cat)
            self.assertIn('unsigned', str(ctx.exception))

    def test_generator_script_both_modes_and_openssl_variants(self) -> None:
        bins = [b for b in (shutil.which('openssl'), '/usr/bin/openssl') if b and Path(b).is_file()]
        seen: set[str] = set()
        unique_bins = []
        for b in bins:
            rp = str(Path(b).resolve())
            if rp not in seen:
                seen.add(rp)
                unique_bins.append(b)
        self.assertTrue(unique_bins)

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            for idx, oss in enumerate(unique_bins):
                for mode in ('self-signed', 'chain'):
                    pfx = td / f'{idx}-{mode}.pfx'
                    cer = td / f'{idx}-{mode}.cer'
                    rcer = td / f'{idx}-{mode}-root.cer'
                    info = GEN_MOD.generate_win7_test_cert(
                        pfx_out=pfx,
                        cer_out=cer,
                        root_cer_out=rcer,
                        mode=mode,
                        password='test-pass-123',
                        openssl_bin=oss,
                    )
                    self.assertEqual(info['mode'], mode)
                    self.assertEqual(info['sigalg'], 'sha1WithRSAEncryption')
                    self.assertEqual(stat.S_IMODE(pfx.stat().st_mode), 0o600)
                    self.assertTrue(cer.is_file())
                    if mode == 'chain':
                        self.assertTrue(rcer.is_file())
                        validate_cert_files([cer, rcer])
                    else:
                        validate_cert_files([cer])
                    # Confirm PFX decrypts cleanly with the same openssl binary
                    env = os.environ.copy()
                    env['VAG_TEST_PASS'] = 'test-pass-123'
                    _openssl('pkcs12', '-in', str(pfx), '-passin', 'env:VAG_TEST_PASS', '-noout', env=env, bin_path=oss)

    def test_iso_builder_end_to_end_fail_closed_and_modes(self) -> None:
        if not shutil.which('hdiutil'):
            self.skipTest('hdiutil required for ISO end-to-end test')

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)

            def _stub_pe(fname: str, x86: bool) -> bytes:
                arch = 'x86' if (x86 or fname == 'neptune_umd_x86.dll') else 'x64'
                if fname == 'viogpu3d.sys':
                    return PE_TEST_MOD.build_synthetic_pe(
                        arch=arch,
                        subsystem=PE_TEST_MOD.IMAGE_SUBSYSTEM_NATIVE,
                        imports={'ntoskrnl.exe': ['ExAllocatePoolWithTag'], 'HAL.dll': ['KeQueryPerformanceCounter']},
                    )
                if fname in ('neptune_umd.dll', 'neptune_umd_x86.dll'):
                    return PE_TEST_MOD.build_synthetic_pe(
                        arch=arch,
                        imports={
                            'KERNEL32.dll': ['SwitchToThread'],
                            'USER32.dll': ['EnumDisplayDevicesA'],
                            'GDI32.dll': ['CreateDCA'],
                        },
                        exports=PE_TEST_MOD.UMD_EXPORTS,
                    )
                if fname == 'vgpusrv.exe':
                    return PE_TEST_MOD.build_synthetic_pe(
                        arch=arch,
                        imports={'KERNEL32.dll': ['ExitProcess'], 'ADVAPI32.dll': ['SetServiceStatus']},
                    )
                if fname == 'viogpuap.exe':
                    return PE_TEST_MOD.build_synthetic_pe(
                        arch=arch,
                        imports={'KERNEL32.dll': ['ExitProcess'], 'USER32.dll': ['SetDisplayConfig'], 'GDI32.dll': ['D3DKMTEscape']},
                    )
                raise AssertionError(f'Unexpected driver file {fname}')

            def make_pkg(pkg_dir: Path, cat_src: Path, x86: bool) -> None:
                pkg_dir.mkdir(parents=True, exist_ok=True)
                files = ISO_MOD.REQUIRED_DRIVER_FILES_X86 if x86 else ISO_MOD.REQUIRED_DRIVER_FILES
                for fname in files:
                    if fname == 'viogpu3d.cat':
                        shutil.copy2(cat_src, pkg_dir / fname)
                    elif fname == 'viogpu3d.inf':
                        (pkg_dir / fname).write_text('[Version]\nDriverVer=12/17/2026,8.17.1.99999\n', encoding='ascii')
                    else:
                        (pkg_dir / fname).write_bytes(_stub_pe(fname, x86=x86))

            agent64 = td / 'vag-agent.exe'
            agent86 = td / 'vag-agent-x86.exe'
            agent64.write_bytes(
                PE_TEST_MOD.build_synthetic_pe(
                    arch='x64',
                    subsystem=PE_TEST_MOD.IMAGE_SUBSYSTEM_WINDOWS_GUI,
                    imports={'KERNEL32.dll': ['ExitProcess'], 'WINHTTP.dll': ['WinHttpOpen']},
                )
            )
            agent86.write_bytes(
                PE_TEST_MOD.build_synthetic_pe(
                    arch='x86',
                    subsystem=PE_TEST_MOD.IMAGE_SUBSYSTEM_WINDOWS_GUI,
                    imports={'KERNEL32.dll': ['ExitProcess'], 'WINHTTP.dll': ['WinHttpOpen']},
                )
            )

            # 1. Broken Issue #21 cert -> ISO build MUST fail closed and not emit output ISO
            bk, bc = _make_self_signed(
                td, 'iso_bad',
                extensions='basicConstraints = critical, CA:TRUE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = codeSigning\n',
                hash_alg='sha256',
            )
            bad_cat = _make_fake_cat(td, 'iso_bad', signer_key=bk, signer_crt=bc)
            make_pkg(td / 'pkg_bad', bad_cat, x86=False)
            make_pkg(td / 'pkg_bad_x86', bad_cat, x86=True)
            bad_iso = td / 'bad.iso'
            res_bad = subprocess.run(
                [
                    sys.executable, str(SCRIPT_DIR / 'build-win7-guest-tools-iso.py'),
                    '--drivers', str(td / 'pkg_bad'),
                    '--drivers-x86', str(td / 'pkg_bad_x86'),
                    '--agent', str(agent64),
                    '--agent-x86', str(agent86),
                    '--no-root-certs',
                    '--output', str(bad_iso),
                ],
                capture_output=True, text=True,
            )
            self.assertNotEqual(res_bad.returncode, 0)
            self.assertIn('0x80096019', res_bad.stderr)
            self.assertFalse(bad_iso.exists())

            # 2. Valid Mode 1 self-signed cert -> ISO build MUST succeed
            gk, gc = _make_self_signed(
                td, 'iso_good',
                extensions='basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = codeSigning\n',
                hash_alg='sha1',
            )
            good_cat = _make_fake_cat(td, 'iso_good', signer_key=gk, signer_crt=gc)
            make_pkg(td / 'pkg_good', good_cat, x86=False)
            make_pkg(td / 'pkg_good_x86', good_cat, x86=True)
            good_iso = td / 'good.iso'
            good_json = td / 'good.version.json'
            res_good = subprocess.run(
                [
                    sys.executable, str(SCRIPT_DIR / 'build-win7-guest-tools-iso.py'),
                    '--drivers', str(td / 'pkg_good'),
                    '--drivers-x86', str(td / 'pkg_good_x86'),
                    '--agent', str(agent64),
                    '--agent-x86', str(agent86),
                    '--no-root-certs',
                    '--version-json-out', str(good_json),
                    '--output', str(good_iso),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(res_good.returncode, 0, res_good.stderr)
            self.assertTrue(good_iso.is_file())
            meta = json.loads(good_json.read_text(encoding='utf-8'))
            self.assertEqual(meta['driver_cert_mode'], 'self-signed')
            self.assertEqual(len(meta['driver_cert_thumbprint']), 40)
            good_entries = set(
                subprocess.check_output(['tar', '-tf', str(good_iso)], text=True).splitlines()
            )
            self.assertIn('cert/WDKTestCert.cer', good_entries)
            self.assertFalse(any(e.startswith('cert/root/') or e.startswith('cert/publisher/') for e in good_entries))
            good_ver = subprocess.check_output(['tar', '-xOf', str(good_iso), 'VERSION.txt'], text=True)
            self.assertIn('DriverCertMode=self-signed', good_ver)
            self.assertIn(f'DriverCertThumbprint={meta["driver_cert_thumbprint"]}', good_ver)

            # 3. Valid Mode 2 chain cert -> ISO build MUST succeed with mode=chain
            rk, rc = _make_self_signed(
                td, 'iso_root', cn='ISO Test Root CA',
                extensions='basicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\n',
            )
            lk, lc = _sign_child(
                td, 'iso_leaf', cn='ISO Test Signer', ca_key=rk, ca_crt=rc,
                extensions='basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = codeSigning\n',
            )
            chain_cat = _make_fake_cat(td, 'iso_chain', signer_key=lk, signer_crt=lc, extra_certs=[rc])
            make_pkg(td / 'pkg_chain', chain_cat, x86=False)
            make_pkg(td / 'pkg_chain_x86', chain_cat, x86=True)
            chain_iso = td / 'chain.iso'
            chain_json = td / 'chain.version.json'
            res_chain = subprocess.run(
                [
                    sys.executable, str(SCRIPT_DIR / 'build-win7-guest-tools-iso.py'),
                    '--drivers', str(td / 'pkg_chain'),
                    '--drivers-x86', str(td / 'pkg_chain_x86'),
                    '--agent', str(agent64),
                    '--agent-x86', str(agent86),
                    '--no-root-certs',
                    '--version-json-out', str(chain_json),
                    '--output', str(chain_iso),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(res_chain.returncode, 0, res_chain.stderr)
            self.assertTrue(chain_iso.is_file())
            meta_chain = json.loads(chain_json.read_text(encoding='utf-8'))
            self.assertEqual(meta_chain['driver_cert_mode'], 'chain')
            self.assertEqual(len(meta_chain['driver_cert_thumbprint']), 40)
            chain_entries = set(
                subprocess.check_output(['tar', '-tf', str(chain_iso)], text=True).splitlines()
            )
            self.assertNotIn('cert/WDKTestCert.cer', chain_entries)
            self.assertIn('cert/root/VAGTestRoot.cer', chain_entries)
            self.assertIn('cert/publisher/VAGTestSigner.cer', chain_entries)
            chain_ver = subprocess.check_output(['tar', '-xOf', str(chain_iso), 'VERSION.txt'], text=True)
            self.assertIn('DriverCertMode=chain', chain_ver)
            self.assertIn(f'DriverCertThumbprint={meta_chain["driver_cert_thumbprint"]}', chain_ver)

    def test_documented_openssl_cli_command_produces_valid_cert(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            key = td / 'doc.key'
            crt = td / 'doc.crt'
            # Exact Option C command documented in docs/CI-SIGNING.md
            _openssl(
                'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-sha1',
                '-keyout', str(key), '-out', str(crt),
                '-days', '3650', '-subj', '/CN=Virtual Aero Glass Test Signing',
                '-addext', 'basicConstraints=critical,CA:FALSE',
                '-addext', 'keyUsage=critical,digitalSignature',
                '-addext', 'extendedKeyUsage=codeSigning',
            )
            res = validate_cert_files([crt])
            self.assertEqual(res.mode, 'self-signed')
            self.assertEqual(res.warnings, ())
            self.assertIsNotNone(res.leaf.basic_constraints)
            self.assertFalse(res.leaf.basic_constraints.is_ca)
            self.assertTrue(res.leaf.basic_constraints.critical)

    def test_ber_indefinite_length_pkcs7_parses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            key, crt = _make_self_signed(
                td, 'ber',
                extensions='basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = codeSigning\n',
            )
            payload = td / 'ber.bin'
            payload.write_bytes(b'indefinite-length-ber-payload')
            cat = td / 'ber.cat'
            # -stream emits BER indefinite-length constructed TLVs (0x80 ... 0x00 0x00)
            _openssl(
                'cms', '-sign', '-binary', '-nodetach', '-stream',
                '-in', str(payload), '-signer', str(crt), '-inkey', str(key),
                '-md', 'sha1', '-outform', 'DER', '-out', str(cat),
            )
            res = validate_catalog_file(cat)
            self.assertEqual(res.mode, 'self-signed')
            self.assertEqual(res.warnings, ())

    def test_openssl_seclevel2_sha1_retry_with_auth_level_0(self) -> None:
        # Simulate Linux OpenSSL 3 DEFAULT:@SECLEVEL=2 rejecting SHA-1 on first verify call
        import unittest.mock as mock
        import win7_cert_validation as mod

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            rk, rc = _make_self_signed(
                td, 'r_sl2', cn='SECLEVEL2 Root',
                extensions='basicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\n',
                hash_alg='sha1',
            )
            _, lc = _sign_child(
                td, 'l_sl2', cn='SECLEVEL2 Leaf', ca_key=rk, ca_crt=rc,
                extensions='basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = codeSigning\n',
                hash_alg='sha1',
            )
            real_run = subprocess.run
            calls: list[list[str]] = []

            def fake_run(cmd, *args, **kwargs):
                calls.append(list(cmd))
                if len(calls) == 1 and 'verify' in cmd and '-auth_level' not in cmd:
                    return subprocess.CompletedProcess(
                        cmd, 2, '', 'error 68 at 0 depth lookup: CA signature digest algorithm too weak\n'
                    )
                return real_run(cmd, *args, **kwargs)

            with mock.patch.object(mod.subprocess, 'run', side_effect=fake_run):
                res = validate_cert_files([lc, rc])
            self.assertEqual(res.mode, 'chain')
            self.assertEqual(len(calls), 2)
            self.assertIn('-auth_level', calls[1])
            self.assertIn('0', calls[1])

    def test_iso_builder_build_manifest_7track_and_fail_closed(self) -> None:
        if not shutil.which('hdiutil'):
            self.skipTest('hdiutil required for ISO end-to-end test')

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            out_win7 = td / 'out-win7'

            rk, rc = _make_self_signed(
                td, 'm_root', cn='Manifest Test Root CA',
                extensions='basicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\n',
                hash_alg='sha1',
            )
            lk, lc = _sign_child(
                td, 'm_leaf', cn='Manifest Test Signer', ca_key=rk, ca_crt=rc,
                extensions='basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = codeSigning\n',
                hash_alg='sha1',
            )
            cat_sha1 = _make_fake_cat(td, 'm_sha1', signer_key=lk, signer_crt=lc, extra_certs=[rc], md='sha1')
            cat_sha256 = _make_fake_cat(td, 'm_sha256', signer_key=lk, signer_crt=lc, extra_certs=[rc], md='sha256')
            leaf_sha1_thumb = validate_catalog_file(cat_sha1).leaf.sha1_thumbprint

            def make_wddm_pkg(pkg_dir: Path, cat_src: Path, x86: bool, kmd_ver: tuple[int, int], kmd_imports: list[str]) -> None:
                pkg_dir.mkdir(parents=True, exist_ok=True)
                files = ISO_MOD.REQUIRED_DRIVER_FILES_X86 if x86 else ISO_MOD.REQUIRED_DRIVER_FILES
                for fname in files:
                    arch = 'x86' if (x86 or fname == 'neptune_umd_x86.dll') else 'x64'
                    if fname == 'viogpu3d.cat':
                        shutil.copy2(cat_src, pkg_dir / fname)
                    elif fname == 'viogpu3d.inf':
                        (pkg_dir / fname).write_text('[Version]\nDriverVer=12/18/2026,8.17.1.58201\n', encoding='ascii')
                    elif fname == 'viogpu3d.sys':
                        (pkg_dir / fname).write_bytes(
                            PE_TEST_MOD.build_synthetic_pe(
                                arch=arch,
                                subsystem=PE_TEST_MOD.IMAGE_SUBSYSTEM_NATIVE,
                                subsystem_version=kmd_ver,
                                os_version=kmd_ver,
                                imports={'ntoskrnl.exe': kmd_imports, 'HAL.dll': ['KeQueryPerformanceCounter']},
                            )
                        )
                    elif fname in ('neptune_umd.dll', 'neptune_umd_x86.dll'):
                        (pkg_dir / fname).write_bytes(
                            PE_TEST_MOD.build_synthetic_pe(
                                arch=arch,
                                imports={'KERNEL32.dll': ['SwitchToThread'], 'USER32.dll': ['EnumDisplayDevicesA'], 'GDI32.dll': ['CreateDCA']},
                                exports=PE_TEST_MOD.UMD_EXPORTS,
                            )
                        )
                    elif fname == 'vgpusrv.exe':
                        (pkg_dir / fname).write_bytes(
                            PE_TEST_MOD.build_synthetic_pe(
                                arch=arch,
                                imports={'KERNEL32.dll': ['ExitProcess'], 'ADVAPI32.dll': ['SetServiceStatus']},
                            )
                        )
                    elif fname == 'viogpuap.exe':
                        (pkg_dir / fname).write_bytes(
                            PE_TEST_MOD.build_synthetic_pe(
                                arch=arch,
                                imports={'KERNEL32.dll': ['ExitProcess'], 'USER32.dll': ['SetDisplayConfig'], 'GDI32.dll': ['D3DKMTEscape']},
                            )
                        )

            make_wddm_pkg(out_win7 / 'pkg58201', cat_sha1, False, (6, 1), ['ExAllocatePoolWithTag'])
            make_wddm_pkg(out_win7 / 'pkg58201-x86', cat_sha1, True, (6, 1), ['ExAllocatePoolWithTag'])
            make_wddm_pkg(out_win7 / 'pkg58201-win8', cat_sha256, False, (6, 2), ['ExAllocatePoolWithTag'])
            make_wddm_pkg(out_win7 / 'pkg58201-win8-x86', cat_sha256, True, (6, 2), ['ExAllocatePoolWithTag'])
            make_wddm_pkg(out_win7 / 'pkg58201-modern', cat_sha256, False, (10, 0), ['ExAllocatePoolWithTag', 'MmMapIoSpaceEx'])
            make_wddm_pkg(out_win7 / 'pkg58201-modern-x86', cat_sha256, True, (10, 0), ['ExAllocatePoolWithTag', 'MmMapIoSpaceEx'])

            xp_dir = out_win7 / 'xp-x86'
            xp_dir.mkdir(parents=True, exist_ok=True)
            (xp_dir / 'viogpu_xp.inf').write_text('[Version]\nDriverVer=12/18/2026,1.0.0.58201\n', encoding='ascii')
            (xp_dir / 'vagvbe.sys').write_bytes(
                PE_TEST_MOD.build_synthetic_pe(
                    arch='x86',
                    subsystem=PE_TEST_MOD.IMAGE_SUBSYSTEM_NATIVE,
                    subsystem_version=(5, 1),
                    os_version=(5, 1),
                    checksum=0x12345678,
                    imports={'VIDEOPRT.SYS': ['VideoPortInitialize']},
                )
            )
            shutil.copy2(cat_sha1, xp_dir / 'viogpu_xp.cat')

            agent_dir = out_win7 / 'agent'
            agent_dir.mkdir(parents=True, exist_ok=True)
            (agent_dir / 'vag-agent.exe').write_bytes(
                PE_TEST_MOD.build_synthetic_pe(
                    arch='x64',
                    subsystem=PE_TEST_MOD.IMAGE_SUBSYSTEM_WINDOWS_GUI,
                    subsystem_version=(5, 2),
                    os_version=(5, 2),
                    imports={'KERNEL32.dll': ['ExitProcess'], 'WINHTTP.dll': ['WinHttpOpen']},
                    delay_imports={'gdiplus.dll': ['GdiplusStartup']},
                )
            )
            (agent_dir / 'vag-agent-x86.exe').write_bytes(
                PE_TEST_MOD.build_synthetic_pe(
                    arch='x86',
                    subsystem=PE_TEST_MOD.IMAGE_SUBSYSTEM_WINDOWS_GUI,
                    subsystem_version=(5, 1),
                    os_version=(5, 1),
                    imports={'KERNEL32.dll': ['ExitProcess'], 'WINHTTP.dll': ['WinHttpOpen']},
                    delay_imports={'gdiplus.dll': ['GdiplusStartup']},
                )
            )
            (agent_dir / 'Setup.exe').write_bytes(
                PE_TEST_MOD.build_synthetic_pe(
                    arch='x86',
                    subsystem=PE_TEST_MOD.IMAGE_SUBSYSTEM_WINDOWS_GUI,
                    subsystem_version=(5, 1),
                    os_version=(5, 1),
                    imports={'KERNEL32.dll': ['ExitProcess'], 'SETUPAPI.dll': ['SetupDiGetClassDevsW'], 'CFGMGR32.dll': ['CM_Get_DevNode_Status']},
                )
            )

            manifest = {
                'schema_version': 1,
                'minor': 58201,
                'date': '12/18/2026',
                'umd_version': '8.17.1.58201',
                'driver_cert_mode': 'chain',
                'driver_cert_thumbprint': leaf_sha1_thumb,
                'xp_cat_status': 'signed-sha1',
                'drivers': {
                    'win7_x64': 'pkg58201',
                    'win7_x86': 'pkg58201-x86',
                    'win8_x64': 'pkg58201-win8',
                    'win8_x86': 'pkg58201-win8-x86',
                    'modern_x64': 'pkg58201-modern',
                    'modern_x86': 'pkg58201-modern-x86',
                    'xp_x86': 'xp-x86',
                },
                'agent': {
                    'x64': 'agent/vag-agent.exe',
                    'x86': 'agent/vag-agent-x86.exe',
                    'setup': 'agent/Setup.exe',
                },
            }
            manifest_path = out_win7 / 'build-manifest.json'
            manifest_path.write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')

            iso_out = td / 'manifest7.iso'
            vjson_out = td / 'manifest7.version.json'
            res = subprocess.run(
                [
                    sys.executable, str(SCRIPT_DIR / 'build-win7-guest-tools-iso.py'),
                    '--build-manifest', str(manifest_path),
                    '--no-root-certs',
                    '--version-json-out', str(vjson_out),
                    '--output', str(iso_out),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(iso_out.is_file())
            entries = set(subprocess.check_output(['tar', '-tf', str(iso_out)], text=True).splitlines())
            for expected in (
                'Setup.exe',
                'agent/vag-agent.exe',
                'agent/vag-agent-x86.exe',
                'cert/root/VAGTestRoot.cer',
                'cert/publisher/VAGTestSigner.cer',
                'drivers/viogpu3d/viogpu3d.sys',
                'drivers/viogpu3d-x86/viogpu3d.sys',
                'drivers/wddm-win8-x64/viogpu3d.sys',
                'drivers/wddm-win8-x86/viogpu3d.sys',
                'drivers/wddm-modern-x64/viogpu3d.sys',
                'drivers/wddm-modern-x86/viogpu3d.sys',
                'drivers/xp-x86/vagvbe.sys',
                'drivers/xp-x86/viogpu_xp.cat',
            ):
                self.assertIn(expected, entries)
            ver_txt = subprocess.check_output(['tar', '-xOf', str(iso_out), 'VERSION.txt'], text=True)
            for marker in (
                'DriverPackage=pkg58201',
                'DriverPackageX86=pkg58201-x86',
                'DriverPackageWin8=pkg58201-win8',
                'DriverPackageWin8X86=pkg58201-win8-x86',
                'DriverPackageModern=pkg58201-modern',
                'DriverPackageModernX86=pkg58201-modern-x86',
                'DriverPackageXpX86=xp-x86',
                'DriverCertMode=chain',
            ):
                self.assertIn(marker, ver_txt)

            # Fail closed when win8_x64 catalog is signed with a different certificate
            ok2, oc2 = _make_self_signed(
                td, 'other_signer', cn='Other Signer',
                extensions='basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = codeSigning\n',
                hash_alg='sha1',
            )
            other_cat = _make_fake_cat(td, 'other_win8', signer_key=ok2, signer_crt=oc2, md='sha256')
            shutil.copy2(other_cat, out_win7 / 'pkg58201-win8' / 'viogpu3d.cat')
            bad_iso = td / 'mismatch.iso'
            res_mm = subprocess.run(
                [
                    sys.executable, str(SCRIPT_DIR / 'build-win7-guest-tools-iso.py'),
                    '--build-manifest', str(manifest_path),
                    '--no-root-certs',
                    '--output', str(bad_iso),
                ],
                capture_output=True, text=True,
            )
            self.assertNotEqual(res_mm.returncode, 0)
            self.assertIn('different certificates', res_mm.stderr)
            self.assertFalse(bad_iso.exists())

            # Restore catalog, then test fail-closed on missing track & path traversal in manifest
            shutil.copy2(cat_sha256, out_win7 / 'pkg58201-win8' / 'viogpu3d.cat')
            bad_manifest = dict(manifest)
            bad_manifest['drivers'] = dict(manifest['drivers'])
            bad_manifest['drivers']['xp_x86'] = '../escape'
            bad_mpath = out_win7 / 'bad-manifest.json'
            bad_mpath.write_text(json.dumps(bad_manifest), encoding='utf-8')
            res_esc = subprocess.run(
                [
                    sys.executable, str(SCRIPT_DIR / 'build-win7-guest-tools-iso.py'),
                    '--build-manifest', str(bad_mpath),
                    '--no-root-certs',
                    '--output', str(td / 'esc.iso'),
                ],
                capture_output=True, text=True,
            )
            self.assertNotEqual(res_esc.returncode, 0)
            self.assertIn('escape', res_esc.stderr)

    def test_iso_builder_virtiofs_manifest_sha256_and_msu_ban(self) -> None:
        import hashlib
        import unittest.mock as mock

        source_dir = Path(__file__).resolve().parents[1]
        real_spec = ISO_MOD.load_expected_winfsp_spec(source_dir)
        self.assertEqual(real_spec['filename'], 'winfsp-2.2.26323.msi')
        self.assertEqual(len(real_spec['sha256']), 64)

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)

            # 1. Fail-closed .msu / .cab ban (WinFsp FLOSS / Microsoft EULA boundary)
            stage_check = td / 'stage_msu_check'
            (stage_check / 'redist').mkdir(parents=True)
            (stage_check / 'redist/winfsp-2.2.26323.msi').write_bytes(b'ok-msi')
            ISO_MOD.verify_no_proprietary_updates(stage_check)
            for ext in ('.msu', '.MSU', '.cab', '.CAB'):
                bad_f = stage_check / f'redist/Windows6.1-KB4474419{ext}'
                bad_f.write_bytes(b'forbidden')
                with self.assertRaisesRegex(ValueError, 'proprietary update archive'):
                    ISO_MOD.verify_no_proprietary_updates(stage_check)
                bad_f.unlink()

            if not shutil.which('hdiutil'):
                self.skipTest('hdiutil required for VirtIO-FS ISO end-to-end test')

            out_win7 = td / 'out-win7'
            rk, rc = _make_self_signed(
                td, 'vfs_root', cn='VioFS Manifest Test Root CA',
                extensions='basicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\n',
                hash_alg='sha1',
            )
            lk, lc = _sign_child(
                td, 'vfs_leaf', cn='VioFS Manifest Test Signer', ca_key=rk, ca_crt=rc,
                extensions='basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = codeSigning\n',
                hash_alg='sha1',
            )
            cat_sha1 = _make_fake_cat(td, 'vfs_sha1', signer_key=lk, signer_crt=lc, extra_certs=[rc], md='sha1')
            cat_sha256 = _make_fake_cat(td, 'vfs_sha256', signer_key=lk, signer_crt=lc, extra_certs=[rc], md='sha256')
            leaf_thumb = validate_catalog_file(cat_sha1).leaf.sha1_thumbprint

            def make_wddm_pkg(pkg_dir: Path, cat_src: Path, x86: bool, kmd_ver: tuple[int, int], kmd_imports: list[str]) -> None:
                pkg_dir.mkdir(parents=True, exist_ok=True)
                files = ISO_MOD.REQUIRED_DRIVER_FILES_X86 if x86 else ISO_MOD.REQUIRED_DRIVER_FILES
                for fname in files:
                    arch = 'x86' if (x86 or fname == 'neptune_umd_x86.dll') else 'x64'
                    if fname == 'viogpu3d.cat':
                        shutil.copy2(cat_src, pkg_dir / fname)
                    elif fname == 'viogpu3d.inf':
                        (pkg_dir / fname).write_text('[Version]\nDriverVer=12/20/2026,8.17.1.58300\n', encoding='ascii')
                    elif fname == 'viogpu3d.sys':
                        (pkg_dir / fname).write_bytes(
                            PE_TEST_MOD.build_synthetic_pe(
                                arch=arch, subsystem=PE_TEST_MOD.IMAGE_SUBSYSTEM_NATIVE,
                                subsystem_version=kmd_ver, os_version=kmd_ver,
                                imports={'ntoskrnl.exe': kmd_imports, 'HAL.dll': ['KeQueryPerformanceCounter']},
                            )
                        )
                    elif fname in ('neptune_umd.dll', 'neptune_umd_x86.dll'):
                        (pkg_dir / fname).write_bytes(
                            PE_TEST_MOD.build_synthetic_pe(
                                arch=arch,
                                imports={'KERNEL32.dll': ['SwitchToThread'], 'GDI32.dll': ['CreateDCA']},
                                exports=PE_TEST_MOD.UMD_EXPORTS,
                            )
                        )
                    elif fname == 'vgpusrv.exe':
                        (pkg_dir / fname).write_bytes(
                            PE_TEST_MOD.build_synthetic_pe(arch=arch, imports={'KERNEL32.dll': ['ExitProcess'], 'ADVAPI32.dll': ['SetServiceStatus']})
                        )
                    elif fname == 'viogpuap.exe':
                        (pkg_dir / fname).write_bytes(
                            PE_TEST_MOD.build_synthetic_pe(arch=arch, imports={'KERNEL32.dll': ['ExitProcess'], 'USER32.dll': ['SetDisplayConfig']})
                        )

            make_wddm_pkg(out_win7 / 'pkg58300', cat_sha1, False, (6, 1), ['ExAllocatePoolWithTag'])
            make_wddm_pkg(out_win7 / 'pkg58300-x86', cat_sha1, True, (6, 1), ['ExAllocatePoolWithTag'])
            make_wddm_pkg(out_win7 / 'pkg58300-win8', cat_sha256, False, (6, 2), ['ExAllocatePoolWithTag'])
            make_wddm_pkg(out_win7 / 'pkg58300-win8-x86', cat_sha256, True, (6, 2), ['ExAllocatePoolWithTag'])
            make_wddm_pkg(out_win7 / 'pkg58300-modern', cat_sha256, False, (10, 0), ['ExAllocatePoolWithTag', 'MmMapIoSpaceEx'])
            make_wddm_pkg(out_win7 / 'pkg58300-modern-x86', cat_sha256, True, (10, 0), ['ExAllocatePoolWithTag', 'MmMapIoSpaceEx'])

            xp_dir = out_win7 / 'xp-x86'
            xp_dir.mkdir(parents=True)
            (xp_dir / 'viogpu_xp.inf').write_text('[Version]\nDriverVer=12/20/2026,1.0.0.58300\n', encoding='ascii')
            (xp_dir / 'vagvbe.sys').write_bytes(
                PE_TEST_MOD.build_synthetic_pe(
                    arch='x86', subsystem=PE_TEST_MOD.IMAGE_SUBSYSTEM_NATIVE,
                    subsystem_version=(5, 1), os_version=(5, 1), checksum=0x1234,
                    imports={'VIDEOPRT.SYS': ['VideoPortInitialize']},
                )
            )
            shutil.copy2(cat_sha1, xp_dir / 'viogpu_xp.cat')

            for rel_dir, arch, cat_src in (
                ('viofs-win7-x64', 'x64', cat_sha1),
                ('viofs-win7-x86', 'x86', cat_sha1),
                ('viofs-modern-x64', 'x64', cat_sha256),
                ('viofs-modern-x86', 'x86', cat_sha256),
            ):
                d = out_win7 / rel_dir
                d.mkdir(parents=True)
                (d / 'viofs.inf').write_text('[Version]\nDriverVer=12/20/2026,1.0.0.58300\n', encoding='ascii')
                (d / 'viofs.sys').write_bytes(
                    PE_TEST_MOD.build_synthetic_pe(
                        arch=arch, subsystem=PE_TEST_MOD.IMAGE_SUBSYSTEM_NATIVE,
                        subsystem_version=(6, 1), os_version=(6, 1), checksum=0x5678,
                        imports={'ntoskrnl.exe': ['ExAllocatePoolWithTag'], 'HAL.dll': ['KeQueryPerformanceCounter'], 'WDFLDR.SYS': ['WdfVersionBind']},
                    )
                )
                shutil.copy2(cat_src, d / 'viofs.cat')

            vfs_dir = out_win7 / 'virtiofs'
            vfs_dir.mkdir(parents=True)
            (vfs_dir / 'virtiofs.exe').write_bytes(
                PE_TEST_MOD.build_synthetic_pe(
                    arch='x64', subsystem=PE_TEST_MOD.IMAGE_SUBSYSTEM_WINDOWS_CUI,
                    subsystem_version=(6, 1), os_version=(6, 1),
                    imports={'KERNEL32.dll': ['CreateFileW'], 'ADVAPI32.dll': ['StartServiceCtrlDispatcherW'], 'USER32.dll': ['RegisterDeviceNotificationW']},
                    delay_imports={'winfsp-x64.dll': ['FspServiceRunEx']},
                )
            )
            (vfs_dir / 'virtiofs-x86.exe').write_bytes(
                PE_TEST_MOD.build_synthetic_pe(
                    arch='x86', subsystem=PE_TEST_MOD.IMAGE_SUBSYSTEM_WINDOWS_CUI,
                    subsystem_version=(6, 1), os_version=(6, 1),
                    imports={'KERNEL32.dll': ['CreateFileW'], 'ADVAPI32.dll': ['StartServiceCtrlDispatcherW'], 'USER32.dll': ['RegisterDeviceNotificationW']},
                    delay_imports={'winfsp-x86.dll': ['FspServiceRunEx']},
                )
            )

            redist_dir = out_win7 / 'redist'
            redist_dir.mkdir(parents=True)
            fake_msi_bytes = b'synthetic-unmodified-winfsp-msi-payload'
            fake_msi_sha = hashlib.sha256(fake_msi_bytes).hexdigest()
            (redist_dir / 'winfsp-2.2.26323.msi').write_bytes(fake_msi_bytes)

            agent_dir = out_win7 / 'agent'
            agent_dir.mkdir(parents=True)
            (agent_dir / 'vag-agent.exe').write_bytes(
                PE_TEST_MOD.build_synthetic_pe(arch='x64', subsystem=PE_TEST_MOD.IMAGE_SUBSYSTEM_WINDOWS_GUI, imports={'KERNEL32.dll': ['ExitProcess']})
            )
            (agent_dir / 'vag-agent-x86.exe').write_bytes(
                PE_TEST_MOD.build_synthetic_pe(arch='x86', subsystem=PE_TEST_MOD.IMAGE_SUBSYSTEM_WINDOWS_GUI, imports={'KERNEL32.dll': ['ExitProcess']})
            )
            (agent_dir / 'Setup.exe').write_bytes(
                PE_TEST_MOD.build_synthetic_pe(arch='x86', subsystem=PE_TEST_MOD.IMAGE_SUBSYSTEM_WINDOWS_GUI, imports={'KERNEL32.dll': ['ExitProcess']})
            )

            manifest = {
                'schema_version': 1,
                'minor': 58300,
                'date': '12/20/2026',
                'umd_version': '8.17.1.58300',
                'driver_cert_mode': 'chain',
                'driver_cert_thumbprint': leaf_thumb,
                'drivers': {
                    'win7_x64': 'pkg58300', 'win7_x86': 'pkg58300-x86',
                    'win8_x64': 'pkg58300-win8', 'win8_x86': 'pkg58300-win8-x86',
                    'modern_x64': 'pkg58300-modern', 'modern_x86': 'pkg58300-modern-x86',
                    'xp_x86': 'xp-x86',
                },
                'viofs': {
                    'win7_x64': 'viofs-win7-x64',
                    'win7_x86': 'viofs-win7-x86',
                    'modern_x64': 'viofs-modern-x64',
                    'modern_x86': 'viofs-modern-x86',
                },
                'virtiofs': {
                    'x64': 'virtiofs/virtiofs.exe',
                    'x86': 'virtiofs/virtiofs-x86.exe',
                },
                'winfsp': {
                    'msi': 'redist/winfsp-2.2.26323.msi',
                    'version': '2.2.26323',
                    'sha256': fake_msi_sha,
                },
                'agent': {
                    'x64': 'agent/vag-agent.exe',
                    'x86': 'agent/vag-agent-x86.exe',
                    'setup': 'agent/Setup.exe',
                },
            }
            manifest_path = out_win7 / 'build-manifest.json'
            manifest_path.write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')

            # 2. Partial VirtIO-FS manifest (missing winfsp) -> fail closed
            partial = dict(manifest)
            partial.pop('winfsp')
            partial_path = out_win7 / 'partial-manifest.json'
            partial_path.write_text(json.dumps(partial), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'partial VirtIO-FS'):
                ISO_MOD.load_build_manifest(partial_path)

            # 3. Subprocess CLI with fake MSI vs real upstream-sources.json SHA-256 -> MUST fail closed
            tampered_iso = td / 'tampered.iso'
            res_tamper = subprocess.run(
                [
                    sys.executable, str(SCRIPT_DIR / 'build-win7-guest-tools-iso.py'),
                    '--build-manifest', str(manifest_path),
                    '--no-root-certs',
                    '--output', str(tampered_iso),
                ],
                capture_output=True, text=True,
            )
            self.assertNotEqual(res_tamper.returncode, 0)
            self.assertIn('SHA-256 mismatch', res_tamper.stderr)
            self.assertFalse(tampered_iso.exists())

            # 4. In-process build with pinned spec matching synthetic MSI -> MUST SUCCEED
            good_iso = td / 'viofs_full.iso'
            patched_spec = {'filename': 'winfsp-2.2.26323.msi', 'sha256': fake_msi_sha, 'version': '2.2.26323'}
            with mock.patch.object(ISO_MOD, 'load_expected_winfsp_spec', return_value=patched_spec):
                rc_ok = ISO_MOD.main([
                    '--build-manifest', str(manifest_path),
                    '--no-root-certs',
                    '--output', str(good_iso),
                ])
            self.assertEqual(rc_ok, 0)
            self.assertTrue(good_iso.is_file())
            entries = set(subprocess.check_output(['tar', '-tf', str(good_iso)], text=True).splitlines())
            for expected in (
                'drivers/viofs-win7-x64/viofs.sys',
                'drivers/viofs-win7-x64/viofs.inf',
                'drivers/viofs-win7-x64/viofs.cat',
                'drivers/viofs-win7-x86/viofs.sys',
                'drivers/viofs-modern-x64/viofs.sys',
                'drivers/viofs-modern-x86/viofs.sys',
                'tools/virtiofs-x64/virtiofs.exe',
                'tools/virtiofs-x86/virtiofs.exe',
                'redist/winfsp-2.2.26323.msi',
            ):
                self.assertIn(expected, entries)
            ver_txt = subprocess.check_output(['tar', '-xOf', str(good_iso), 'VERSION.txt'], text=True)
            for marker in (
                'DriverVerVioFsWin7X64=12/20/2026,1.0.0.58300',
                'DriverVerVioFsModernX86=12/20/2026,1.0.0.58300',
                'VirtioFsSvcX64=tools/virtiofs-x64/virtiofs.exe',
                'VirtioFsSvcX86=tools/virtiofs-x86/virtiofs.exe',
                'WinFspMsi=redist/winfsp-2.2.26323.msi',
                f'WinFspSha256={fake_msi_sha}',
            ):
                self.assertIn(marker, ver_txt)

            # 5. Tamper MSI payload after manifest hash -> verify_winfsp_msi_sha256 fails closed
            (redist_dir / 'winfsp-2.2.26323.msi').write_bytes(b'corrupted-msi')
            with mock.patch.object(ISO_MOD, 'load_expected_winfsp_spec', return_value=patched_spec):
                with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
                    ISO_MOD.main([
                        '--build-manifest', str(manifest_path),
                        '--no-root-certs',
                        '--output', str(td / 'bad_msi.iso'),
                    ])
            (redist_dir / 'winfsp-2.2.26323.msi').write_bytes(fake_msi_bytes)

            # 5b. Manifest winfsp.sha256 disagrees with actual / pinned SHA-256 -> fail closed
            with self.assertRaisesRegex(ValueError, 'mismatch vs build-manifest.json'):
                ISO_MOD.verify_winfsp_msi_sha256(
                    redist_dir / 'winfsp-2.2.26323.msi',
                    fake_msi_sha,
                    manifest_sha256='0' * 64,
                )

            # 6. Sign viofs-modern-x64/viofs.cat with a different signer -> MUST fail closed
            ok2, oc2 = _make_self_signed(
                td, 'vfs_other', cn='Other VioFS Signer',
                extensions='basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = codeSigning\n',
                hash_alg='sha1',
            )
            other_cat = _make_fake_cat(td, 'vfs_other_cat', signer_key=ok2, signer_crt=oc2, md='sha256')
            shutil.copy2(other_cat, out_win7 / 'viofs-modern-x64' / 'viofs.cat')
            with mock.patch.object(ISO_MOD, 'load_expected_winfsp_spec', return_value=patched_spec):
                with self.assertRaisesRegex(CertValidationError, 'different certificates'):
                    ISO_MOD.main([
                        '--build-manifest', str(manifest_path),
                        '--no-root-certs',
                        '--output', str(td / 'bad_viofs_cat.iso'),
                    ])

    def test_iso_builder_vista_wddm10_tracks_sha1_and_fail_closed(self) -> None:
        if not shutil.which('hdiutil'):
            self.skipTest('hdiutil required for ISO end-to-end test')

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            out_win7 = td / 'out-vista'

            rk, rc = _make_self_signed(
                td, 'v_root', cn='Vista Test Root CA',
                extensions='basicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\n',
                hash_alg='sha1',
            )
            lk, lc = _sign_child(
                td, 'v_leaf', cn='Vista Test Signer', ca_key=rk, ca_crt=rc,
                extensions='basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = codeSigning\n',
                hash_alg='sha1',
            )
            cat_sha1 = _make_fake_cat(td, 'v_sha1', signer_key=lk, signer_crt=lc, extra_certs=[rc], md='sha1')
            cat_sha256 = _make_fake_cat(td, 'v_sha256', signer_key=lk, signer_crt=lc, extra_certs=[rc], md='sha256')
            leaf_thumb = validate_catalog_file(cat_sha1).leaf.sha1_thumbprint

            def make_wddm_pkg(
                pkg_dir: Path,
                cat_src: Path,
                x86: bool,
                kmd_ver: tuple[int, int],
                user_ver: tuple[int, int] = (6, 0),
                ap_user32_imports: list[str] | None = None,
            ) -> None:
                pkg_dir.mkdir(parents=True, exist_ok=True)
                files = ISO_MOD.REQUIRED_DRIVER_FILES_X86 if x86 else ISO_MOD.REQUIRED_DRIVER_FILES
                for fname in files:
                    arch = 'x86' if (x86 or fname == 'neptune_umd_x86.dll') else 'x64'
                    if fname == 'viogpu3d.cat':
                        shutil.copy2(cat_src, pkg_dir / fname)
                    elif fname == 'viogpu3d.inf':
                        (pkg_dir / fname).write_text('[Version]\nDriverVer=12/20/2026,8.17.1.58214\n', encoding='ascii')
                    elif fname == 'viogpu3d.sys':
                        (pkg_dir / fname).write_bytes(
                            PE_TEST_MOD.build_synthetic_pe(
                                arch=arch,
                                subsystem=PE_TEST_MOD.IMAGE_SUBSYSTEM_NATIVE,
                                subsystem_version=kmd_ver,
                                os_version=kmd_ver,
                                checksum=0x0001BEEF,
                                imports={'ntoskrnl.exe': ['ExAllocatePoolWithTag'], 'HAL.dll': ['KeQueryPerformanceCounter']},
                            )
                        )
                    elif fname in ('neptune_umd.dll', 'neptune_umd_x86.dll'):
                        (pkg_dir / fname).write_bytes(
                            PE_TEST_MOD.build_synthetic_pe(
                                arch=arch,
                                subsystem_version=user_ver,
                                os_version=user_ver,
                                imports={'KERNEL32.dll': ['SwitchToThread'], 'USER32.dll': ['EnumDisplayDevicesA'], 'GDI32.dll': ['CreateDCA']},
                                exports=PE_TEST_MOD.UMD_EXPORTS,
                            )
                        )
                    elif fname == 'vgpusrv.exe':
                        (pkg_dir / fname).write_bytes(
                            PE_TEST_MOD.build_synthetic_pe(
                                arch=arch,
                                subsystem_version=user_ver,
                                os_version=user_ver,
                                imports={'KERNEL32.dll': ['ExitProcess'], 'ADVAPI32.dll': ['SetServiceStatus']},
                            )
                        )
                    elif fname == 'viogpuap.exe':
                        (pkg_dir / fname).write_bytes(
                            PE_TEST_MOD.build_synthetic_pe(
                                arch=arch,
                                subsystem_version=user_ver,
                                os_version=user_ver,
                                imports={
                                    'KERNEL32.dll': ['GetModuleHandleW', 'GetProcAddress', 'ExitProcess'],
                                    'USER32.dll': ap_user32_imports or ['EnumDisplaySettingsW', 'ChangeDisplaySettingsExW'],
                                    'GDI32.dll': ['D3DKMTEscape'],
                                },
                            )
                        )

            make_wddm_pkg(out_win7 / 'pkg58214-vista', cat_sha1, False, (6, 0))
            make_wddm_pkg(out_win7 / 'pkg58214-vista-x86', cat_sha1, True, (6, 0))
            make_wddm_pkg(out_win7 / 'pkg58214', cat_sha1, False, (6, 1))
            make_wddm_pkg(out_win7 / 'pkg58214-x86', cat_sha1, True, (6, 1))
            make_wddm_pkg(out_win7 / 'pkg58214-win8', cat_sha256, False, (6, 2))
            make_wddm_pkg(out_win7 / 'pkg58214-win8-x86', cat_sha256, True, (6, 2))
            make_wddm_pkg(out_win7 / 'pkg58214-modern', cat_sha256, False, (10, 0))
            make_wddm_pkg(out_win7 / 'pkg58214-modern-x86', cat_sha256, True, (10, 0))

            xp_dir = out_win7 / 'xp-x86'
            xp_dir.mkdir(parents=True)
            (xp_dir / 'viogpu_xp.inf').write_text('[Version]\nDriverVer=12/20/2026,1.0.0.58214\n', encoding='ascii')
            (xp_dir / 'vagvbe.sys').write_bytes(
                PE_TEST_MOD.build_synthetic_pe(
                    arch='x86',
                    subsystem=PE_TEST_MOD.IMAGE_SUBSYSTEM_NATIVE,
                    subsystem_version=(5, 1),
                    os_version=(5, 1),
                    checksum=0x12345678,
                    imports={'VIDEOPRT.SYS': ['VideoPortInitialize']},
                )
            )
            shutil.copy2(cat_sha1, xp_dir / 'viogpu_xp.cat')

            agent_dir = out_win7 / 'agent'
            agent_dir.mkdir(parents=True)
            (agent_dir / 'vag-agent.exe').write_bytes(
                PE_TEST_MOD.build_synthetic_pe(arch='x64', subsystem=PE_TEST_MOD.IMAGE_SUBSYSTEM_WINDOWS_GUI, subsystem_version=(5, 2), os_version=(5, 2), imports={'KERNEL32.dll': ['ExitProcess']})
            )
            (agent_dir / 'vag-agent-x86.exe').write_bytes(
                PE_TEST_MOD.build_synthetic_pe(arch='x86', subsystem=PE_TEST_MOD.IMAGE_SUBSYSTEM_WINDOWS_GUI, subsystem_version=(5, 1), os_version=(5, 1), imports={'KERNEL32.dll': ['ExitProcess']})
            )
            (agent_dir / 'Setup.exe').write_bytes(
                PE_TEST_MOD.build_synthetic_pe(arch='x86', subsystem=PE_TEST_MOD.IMAGE_SUBSYSTEM_WINDOWS_GUI, subsystem_version=(5, 1), os_version=(5, 1), imports={'KERNEL32.dll': ['ExitProcess']})
            )

            manifest = {
                'schema_version': 1,
                'minor': 58214,
                'date': '12/20/2026',
                'umd_version': '8.17.1.58214',
                'driver_cert_mode': 'chain',
                'driver_cert_thumbprint': leaf_thumb,
                'drivers': {
                    'vista_x64': 'pkg58214-vista',
                    'vista_x86': 'pkg58214-vista-x86',
                    'win7_x64': 'pkg58214',
                    'win7_x86': 'pkg58214-x86',
                    'win8_x64': 'pkg58214-win8',
                    'win8_x86': 'pkg58214-win8-x86',
                    'modern_x64': 'pkg58214-modern',
                    'modern_x86': 'pkg58214-modern-x86',
                    'xp_x86': 'xp-x86',
                },
                'agent': {
                    'x64': 'agent/vag-agent.exe',
                    'x86': 'agent/vag-agent-x86.exe',
                    'setup': 'agent/Setup.exe',
                },
            }
            manifest_path = out_win7 / 'build-manifest.json'
            manifest_path.write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')

            iso_out = td / 'vista_full.iso'
            res = subprocess.run(
                [
                    sys.executable, str(SCRIPT_DIR / 'build-win7-guest-tools-iso.py'),
                    '--build-manifest', str(manifest_path),
                    '--no-root-certs',
                    '--output', str(iso_out),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(iso_out.is_file())
            entries = set(subprocess.check_output(['tar', '-tf', str(iso_out)], text=True).splitlines())
            for expected in (
                'drivers/vista-x64/viogpu3d.sys',
                'drivers/vista-x64/viogpu3d.inf',
                'drivers/vista-x64/viogpu3d.cat',
                'drivers/vista-x64/neptune_umd.dll',
                'drivers/vista-x64/neptune_umd_x86.dll',
                'drivers/vista-x64/vgpusrv.exe',
                'drivers/vista-x64/viogpuap.exe',
                'drivers/vista-x86/viogpu3d.sys',
                'drivers/vista-x86/viogpu3d.inf',
                'drivers/vista-x86/viogpu3d.cat',
                'drivers/vista-x86/neptune_umd.dll',
            ):
                self.assertIn(expected, entries)
            ver_txt = subprocess.check_output(['tar', '-xOf', str(iso_out), 'VERSION.txt'], text=True)
            for marker in (
                'DriverPackageVista=pkg58214-vista',
                'DriverVerVista=12/20/2026,8.17.1.58214',
                'DriverPackageVistaX86=pkg58214-vista-x86',
                'DriverVerVistaX86=12/20/2026,8.17.1.58214',
            ):
                self.assertIn(marker, ver_txt)

            # Fail closed: SHA-256 catalog on Vista track MUST be rejected (Vista SP2 requires pure SHA-1)
            shutil.copy2(cat_sha256, out_win7 / 'pkg58214-vista' / 'viogpu3d.cat')
            res_sha2 = subprocess.run(
                [
                    sys.executable, str(SCRIPT_DIR / 'build-win7-guest-tools-iso.py'),
                    '--build-manifest', str(manifest_path),
                    '--no-root-certs',
                    '--output', str(td / 'vista_bad_sha2.iso'),
                ],
                capture_output=True, text=True,
            )
            self.assertNotEqual(res_sha2.returncode, 0)
            self.assertIn('sha1', res_sha2.stderr.lower())
            shutil.copy2(cat_sha1, out_win7 / 'pkg58214-vista' / 'viogpu3d.cat')

            # Fail closed: Win7 SetDisplayConfig import in Vista viogpuap.exe MUST be rejected
            (out_win7 / 'pkg58214-vista' / 'viogpuap.exe').write_bytes(
                PE_TEST_MOD.build_synthetic_pe(
                    arch='x64',
                    subsystem_version=(6, 0),
                    os_version=(6, 0),
                    imports={'KERNEL32.dll': ['ExitProcess'], 'USER32.dll': ['SetDisplayConfig']},
                )
            )
            res_ccd = subprocess.run(
                [
                    sys.executable, str(SCRIPT_DIR / 'build-win7-guest-tools-iso.py'),
                    '--build-manifest', str(manifest_path),
                    '--no-root-certs',
                    '--output', str(td / 'vista_bad_ccd.iso'),
                ],
                capture_output=True, text=True,
            )
            self.assertNotEqual(res_ccd.returncode, 0)
            self.assertIn('SetDisplayConfig', res_ccd.stderr)


if __name__ == '__main__':
    unittest.main(verbosity=2)
