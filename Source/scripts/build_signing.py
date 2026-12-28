"""Shared Keychain resolution, codesign flags and privileged-helper requirements."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import plistlib
import re
import ssl
import subprocess
import sys
from typing import NamedTuple

LOCAL_NAME = 'Virtual Intel Mac Local Development'
SHA1 = re.compile(r'[A-Fa-f0-9]{40}')
DEVELOPER_ID = 'Developer ID Application'
APPLE_DEVELOPMENT = 'Apple Development'
APPLE_ISSUERS = {
    DEVELOPER_ID: 'Developer ID Certification Authority',
    APPLE_DEVELOPMENT: 'Apple Worldwide Developer Relations Certification Authority',
    'Apple Distribution': 'Apple Worldwide Developer Relations Certification Authority',
}


class CertificateInfo(NamedTuple):
    fingerprint: str
    common_name: str = ''
    issuer: str = ''
    team_id: str = ''
    apple_kind: str = ''


def _output(command, **kwargs):
    try:
        return subprocess.check_output(command, text=True, **kwargs)
    except (OSError, subprocess.CalledProcessError, UnicodeError) as error:
        raise RuntimeError(f'Cannot inspect signing identity using {command[0]} {command[1]}') from error


def find_identity(requested: str) -> str | None:
    """Return a unique valid signing fingerprint, or None only for a missing identity."""
    listing = _output(['security', 'find-identity', '-v', '-p', 'codesigning'])
    entries = re.findall(r'^\s*\d+\)\s+([a-fA-F0-9]{40})\s+"(.*)"\s*$', listing, re.M)
    count = re.search(r'^\s*(\d+) valid identities found\s*$', listing, re.M)
    if (count and int(count[1]) != len(entries)) or (not entries and not count):
        raise RuntimeError('Cannot parse valid codesigning identities from the Keychain')
    by_hash = SHA1.fullmatch(requested)
    matches = {fingerprint.upper() for fingerprint, cn in entries
               if (fingerprint.upper() == requested.upper() if by_hash else cn == requested)}
    if len(matches) > 1:
        raise RuntimeError(f'Ambiguous codesigning identity "{requested}" has multiple certificates. '
                           'Select an exact SHA-1 or resolve duplicate local identities in Keychain.')
    return next(iter(matches), None)


def _certificate_pem(fingerprint: str) -> str:
    # Hash the actual DER. The ordering and hash labels printed by security
    # differ across macOS versions and the same CN can occur more than once.
    listing = _output(['security', 'find-certificate', '-a', '-Z', '-p'])
    for pem in re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', listing, re.S):
        try:
            der = ssl.PEM_cert_to_DER_cert(pem)
        except ValueError as error:
            raise RuntimeError('Cannot decode Keychain certificate') from error
        if hashlib.sha1(der).hexdigest().upper() == fingerprint:
            return pem + '\n'
    raise RuntimeError(f'Cannot find signing certificate for SHA-1 {fingerprint}')


def _name_fields(name: str) -> dict[str, str]:
    # OpenSSL RFC2253 escapes commas and plus signs inside attribute values.
    fields = {}
    for key, value in re.findall(r'(?:^|[,+])(\w+)=((?:\\.|[^\\,+])*)', name):
        if key in fields and key in ('CN', 'OU', 'O'):
            raise RuntimeError(f'Ambiguous {key} in signing certificate')
        fields[key] = re.sub(r'\\(.)', r'\1', value)
    if not fields.get('CN'):
        raise RuntimeError('Missing subject or issuer CN in signing certificate')
    return fields


def inspect_certificate(fingerprint: str) -> CertificateInfo:
    pem = _certificate_pem(fingerprint)
    info = _output(['openssl', 'x509', '-noout', '-subject', '-issuer',
                    '-nameopt', 'RFC2253,utf8,-esc_msb'], input=pem)
    names = dict(re.findall(r'^(subject|issuer)\s*=\s*(.+)$', info, re.M))
    subject = _name_fields(names.get('subject', ''))
    issuer = _name_fields(names.get('issuer', ''))
    cn = subject['CN']
    kind = cn.partition(': ')[0]
    if kind in APPLE_ISSUERS and issuer != subject:
        if issuer['CN'] != APPLE_ISSUERS[kind] or issuer.get('O') != 'Apple Inc.':
            raise RuntimeError(f'Unexpected issuer for {kind} signing certificate')
        team_id = subject.get('OU', '')
        if not re.fullmatch(r'[A-Z0-9]{10}', team_id):
            raise RuntimeError(f'Missing or invalid Team ID (subject OU) for {kind}')
        return CertificateInfo(fingerprint, cn, issuer['CN'], team_id, kind)
    return CertificateInfo(fingerprint, cn, issuer['CN'])


def resolve_certificate(source: Path, requested: str | None = None) -> CertificateInfo:
    """Resolve once before signing. Only an explicit empty string or '-' is ad hoc."""
    source = Path(source)
    if requested is None:
        requested = os.environ.get('VIM_CODESIGN_IDENTITY', 'local')
    if requested in ('', '-'):
        return CertificateInfo('-')

    shared = source / 'Private/DevelopmentSigning/Identity.plist'
    private = shared.is_file()
    local = requested.lower() == 'local'
    if local or private:
        # setup restores the authoritative private key or reuses the public
        # builder's persistent local identity. Never pass literal "local" to codesign.
        try:
            subprocess.run([sys.executable, str(source / 'scripts/setup-development-signing.py')], check=True)
            receipt = shared if private else source / 'Build/DevelopmentSigning.plist'
            configured = plistlib.loads(receipt.read_bytes())['Identity'].upper()
        except (OSError, subprocess.CalledProcessError, KeyError, plistlib.InvalidFileException) as error:
            raise RuntimeError('Cannot configure the persistent development signing identity') from error
        if not SHA1.fullmatch(configured):
            raise RuntimeError('Invalid development signing identity receipt')
        if local:
            requested = configured

    fingerprint = find_identity(requested)
    if not fingerprint:
        raise RuntimeError(f'Cannot resolve codesigning identity "{requested}" by exact CN or SHA-1')
    if private and fingerprint != configured:
        raise RuntimeError('Private-repository builds must use the checked-in shared signing identity.')
    cert = inspect_certificate(fingerprint)
    if not SHA1.fullmatch(requested) and requested != cert.common_name:
        raise RuntimeError('Keychain identity name does not match the certificate subject CN')
    return cert


def resolve_identity(source, requested=None):
    """Universal host builds require a persistent identity across updates."""
    # The arm64 packaging path opts into ad hoc signing via resolve_certificate.
    # Keep the existing universal builders' empty override and '-' semantics.
    requested = requested or os.environ.get('VIM_CODESIGN_IDENTITY') or 'local'
    if requested == '-':
        raise RuntimeError('Host builds require a persistent signing identity, not ad-hoc signing.')
    return resolve_certificate(source, requested).fingerprint


def codesign_flags(cert_info: CertificateInfo) -> list[str]:
    command = ['codesign', '--force', '--sign', cert_info.fingerprint]
    if cert_info.apple_kind:
        return command + ['--options', 'runtime', '--timestamp']
    return command + ['--timestamp=none']


def should_embed_usb_helper(identity: str, mode: str) -> bool:
    if mode == 'skip':
        return False
    if identity in ('', '-'):
        if mode == 'require':
            raise RuntimeError('USB helper requires a persistent signing identity. '
                               'Pass --signing-identity local or a Developer ID.')
        return False
    return True


def build_smjobbless_requirements(app_id: str, helper_label: str, cert_info: CertificateInfo) -> tuple[str, str]:
    """Return the helper's authorized client and the app's required helper."""
    if not SHA1.fullmatch(cert_info.fingerprint):
        raise RuntimeError('Privileged helpers require a persistent signing identity')

    def requirement(identifier):
        if not re.fullmatch(r'[A-Za-z0-9.-]+', identifier):
            raise RuntimeError('Invalid application or helper identifier')
        if cert_info.apple_kind == DEVELOPER_ID:
            if not re.fullmatch(r'[A-Z0-9]{10}', cert_info.team_id):
                raise RuntimeError('Invalid Developer ID Team ID')
            # TN3127. Permit renewals within this Team ID and certificate class.
            return (f'anchor apple generic and identifier "{identifier}" and '
                    'certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and '
                    'certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and '
                    f'certificate leaf[subject.OU] = "{cert_info.team_id}"')
        if cert_info.apple_kind == APPLE_DEVELOPMENT:
            if not re.fullmatch(r'[A-Z0-9]{10}', cert_info.team_id):
                raise RuntimeError('Invalid Apple Development Team ID')
            # TN3127. Bind Apple WWDR intermediate + Apple Development leaf OID + Team ID.
            return (f'anchor apple generic and identifier "{identifier}" and '
                    'certificate 1[field.1.2.840.113635.100.6.2.1] /* exists */ and '
                    'certificate leaf[field.1.2.840.113635.100.6.1.12] /* exists */ and '
                    f'certificate leaf[subject.OU] = "{cert_info.team_id}"')
        return f'identifier "{identifier}" and certificate leaf = H"{cert_info.fingerprint}"'

    return requirement(app_id), requirement(helper_label)
