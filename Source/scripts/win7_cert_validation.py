#!/usr/bin/env python3
"""ASN.1 DER PKCS#7 / X.509 validator for Windows 7 driver signing certificates.

Validates driver catalog (.cat) PKCS#7 SignedData and standalone X.509
certificates against Windows 7 SP1 SetupAPI / Authenticode / KMCS requirements
without depending on version-specific OpenSSL text output formatting.

Key defects caught (fail-closed):
  - End-entity (leaf) signer marked Basic Constraints CA:TRUE (causes
    0x80096019 TRUST_E_BASIC_CONSTRAINTS on Windows 7 Authenticode / SetupAPI)
  - Basic Constraints CA:TRUE paired with Key Usage missing keyCertSign
    (RFC 5280 §4.2.1.3/§4.2.1.9 violation; exact Issue #21 defect)
  - End-entity signer asserting keyCertSign, or critical Key Usage missing
    digitalSignature
  - Missing Code Signing EKU (1.3.6.1.5.5.7.3.3)
  - Expired or not-yet-valid certificates
  - Multi-cert chains missing their issuing CA / self-signed Root CA, or with
    CA certs lacking Basic Constraints CA:TRUE / Key Usage keyCertSign /
    exceeding pathLenConstraint
  - x64 vs x86 catalog signer certificate mismatch
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

OID_PKCS7_SIGNED_DATA = '1.2.840.113549.1.7.2'

# X.509 extension OIDs
OID_SUBJECT_KEY_ID = '2.5.29.14'
OID_KEY_USAGE = '2.5.29.15'
OID_BASIC_CONSTRAINTS = '2.5.29.19'
OID_AUTHORITY_KEY_ID = '2.5.29.35'
OID_EXT_KEY_USAGE = '2.5.29.37'

# EKU OIDs
OID_EKU_CODE_SIGNING = '1.3.6.1.5.5.7.3.3'
OID_EKU_ANY = '2.5.29.37.0'

# Attribute type OIDs (for readable DN summaries)
DN_OID_NAMES = {
    '2.5.4.3': 'CN',
    '2.5.4.6': 'C',
    '2.5.4.7': 'L',
    '2.5.4.8': 'ST',
    '2.5.4.10': 'O',
    '2.5.4.11': 'OU',
}

# Signature / digest OIDs
OID_SHA1 = '1.3.14.3.2.26'
OID_SHA256 = '2.16.840.1.101.3.4.2.1'
OID_SHA384 = '2.16.840.1.101.3.4.2.2'
OID_SHA512 = '2.16.840.1.101.3.4.2.3'

SIG_ALG_NAMES = {
    '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
    '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
    '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
    '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
    '1.2.840.10045.4.1': 'ecdsa-with-SHA1',
    '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
    '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
    '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
}

DIGEST_ALG_NAMES = {
    OID_SHA1: 'sha1',
    OID_SHA256: 'sha256',
    OID_SHA384: 'sha384',
    OID_SHA512: 'sha512',
}

KEY_USAGE_BIT_NAMES = (
    'digitalSignature',
    'nonRepudiation',
    'keyEncipherment',
    'dataEncipherment',
    'keyAgreement',
    'keyCertSign',
    'cRLSign',
    'encipherOnly',
    'decipherOnly',
)

PEM_CERT_RE = re.compile(
    r'-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----'
)


class CertValidationError(ValueError):
    """Raised when a driver signing certificate or catalog chain fails validation."""


@dataclass(frozen=True)
class Asn1Tlv:
    tag: int
    start: int
    content_start: int
    content_end: int
    end: int
    indefinite: bool = False

    def raw(self, data: bytes) -> bytes:
        return data[self.start:self.end]

    def content(self, data: bytes) -> bytes:
        return data[self.content_start:self.content_end]


def _parse_tlv(data: bytes, offset: int = 0, limit: int | None = None) -> Asn1Tlv:
    """Parse one ASN.1 DER/BER TLV (supports both definite and indefinite lengths)."""
    end_limit = len(data) if limit is None else limit
    if offset >= end_limit:
        raise CertValidationError(f'Unexpected EOF in ASN.1 data at offset {offset}')

    start = offset
    tag = data[offset]
    offset += 1
    if (tag & 0x1F) == 0x1F:
        # High-tag-number form (rare in X.509/CMS, handle defensively)
        while offset < end_limit and (data[offset] & 0x80):
            offset += 1
        if offset >= end_limit:
            raise CertValidationError(f'Truncated high-tag-number at offset {start}')
        offset += 1

    if offset >= end_limit:
        raise CertValidationError(f'Truncated length byte at offset {start}')

    length_byte = data[offset]
    offset += 1
    if length_byte == 0x80:
        if not (tag & 0x20):
            raise CertValidationError(f'Indefinite length on primitive tag 0x{tag:02x} at {start}')
        content_start = offset
        cur = offset
        while True:
            if cur + 1 >= end_limit:
                raise CertValidationError(f'Unterminated indefinite-length TLV starting at {start}')
            if data[cur] == 0x00 and data[cur + 1] == 0x00:
                return Asn1Tlv(tag, start, content_start, cur, cur + 2, indefinite=True)
            child = _parse_tlv(data, cur, end_limit)
            cur = child.end
    elif length_byte < 0x80:
        length = length_byte
    else:
        num_bytes = length_byte & 0x7F
        if num_bytes == 0 or num_bytes > 4 or offset + num_bytes > end_limit:
            raise CertValidationError(f'Invalid DER length encoding at offset {start}')
        length = int.from_bytes(data[offset:offset + num_bytes], 'big')
        offset += num_bytes

    content_start = offset
    content_end = offset + length
    if content_end > end_limit:
        raise CertValidationError(
            f'ASN.1 TLV at {start} extends past buffer ({content_end} > {end_limit})'
        )
    return Asn1Tlv(tag, start, content_start, content_end, content_end, indefinite=False)


def _iter_children(data: bytes, parent: Asn1Tlv) -> list[Asn1Tlv]:
    children: list[Asn1Tlv] = []
    cur = parent.content_start
    while cur < parent.content_end:
        child = _parse_tlv(data, cur, parent.content_end)
        children.append(child)
        cur = child.end
    return children


def _decode_oid(raw: bytes) -> str:
    if not raw:
        raise CertValidationError('Empty ASN.1 OID')
    first = raw[0]
    arcs = [first // 40, first % 40]
    val = 0
    in_arc = False
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        in_arc = True
        if not (b & 0x80):
            arcs.append(val)
            val = 0
            in_arc = False
    if in_arc:
        raise CertValidationError('Truncated ASN.1 OID arc')
    return '.'.join(str(a) for a in arcs)


def _decode_integer(raw: bytes) -> int:
    if not raw:
        raise CertValidationError('Empty ASN.1 INTEGER')
    return int.from_bytes(raw, 'big', signed=True)


def _decode_x509_time(tag: int, raw: bytes) -> datetime:
    text = raw.decode('ascii', errors='strict')
    if tag == 0x17:  # UTCTime: YYMMDDHHMM[SS]Z
        m = re.fullmatch(r'(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z', text)
        if not m:
            raise CertValidationError(f'Unsupported UTCTime format: {text!r}')
        yy = int(m.group(1))
        year = 1900 + yy if yy >= 50 else 2000 + yy
        sec = int(m.group(6)) if m.group(6) is not None else 0
        return datetime(
            year, int(m.group(2)), int(m.group(3)),
            int(m.group(4)), int(m.group(5)), sec,
            tzinfo=timezone.utc,
        )
    if tag == 0x18:  # GeneralizedTime: YYYYMMDDHHMMSSZ
        m = re.fullmatch(r'(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z', text)
        if not m:
            raise CertValidationError(f'Unsupported GeneralizedTime format: {text!r}')
        return datetime(
            int(m.group(1)), int(m.group(2)), int(m.group(3)),
            int(m.group(4)), int(m.group(5)), int(m.group(6)),
            tzinfo=timezone.utc,
        )
    raise CertValidationError(f'Unexpected ASN.1 time tag 0x{tag:02x}')


def _decode_name_summary(data: bytes, name_tlv: Asn1Tlv) -> str:
    parts: list[str] = []
    if name_tlv.tag != 0x30:
        return ''
    for rdn in _iter_children(data, name_tlv):
        if rdn.tag != 0x31:
            continue
        for atv in _iter_children(data, rdn):
            if atv.tag != 0x30:
                continue
            kv = _iter_children(data, atv)
            if len(kv) < 2 or kv[0].tag != 0x06:
                continue
            oid = _decode_oid(kv[0].content(data))
            label = DN_OID_NAMES.get(oid, oid)
            val_bytes = kv[1].content(data)
            if kv[1].tag == 0x1E:  # BMPString (UTF-16BE)
                val = val_bytes.decode('utf-16-be', errors='replace')
            else:
                val = val_bytes.decode('utf-8', errors='replace')
            parts.append(f'{label}={val}')
    return ', '.join(parts)


def _decode_algorithm_oid(data: bytes, alg_tlv: Asn1Tlv) -> str:
    if alg_tlv.tag != 0x30:
        raise CertValidationError(f'Expected AlgorithmIdentifier SEQUENCE, got 0x{alg_tlv.tag:02x}')
    children = _iter_children(data, alg_tlv)
    if not children or children[0].tag != 0x06:
        raise CertValidationError('AlgorithmIdentifier missing OID')
    return _decode_oid(children[0].content(data))


@dataclass(frozen=True)
class BasicConstraints:
    critical: bool
    is_ca: bool
    path_len: int | None


@dataclass(frozen=True)
class KeyUsage:
    critical: bool
    bits: frozenset[str]


@dataclass(frozen=True)
class ExtendedKeyUsage:
    critical: bool
    oids: tuple[str, ...]


@dataclass(frozen=True)
class X509Certificate:
    raw_der: bytes
    version: int
    serial_der: bytes
    signature_alg_oid: str
    issuer_der: bytes
    subject_der: bytes
    issuer_summary: str
    subject_summary: str
    not_before: datetime
    not_after: datetime
    basic_constraints: BasicConstraints | None
    key_usage: KeyUsage | None
    extended_key_usage: ExtendedKeyUsage | None
    subject_key_id: bytes | None
    authority_key_id: bytes | None

    @property
    def sha1_thumbprint(self) -> str:
        return hashlib.sha1(self.raw_der).hexdigest().upper()

    @property
    def sha256_thumbprint(self) -> str:
        return hashlib.sha256(self.raw_der).hexdigest().upper()

    @property
    def signature_alg_name(self) -> str:
        return SIG_ALG_NAMES.get(self.signature_alg_oid, self.signature_alg_oid)

    @property
    def is_self_issued(self) -> bool:
        return self.issuer_der == self.subject_der

    @property
    def pem(self) -> str:
        b64 = base64.encodebytes(self.raw_der).decode('ascii')
        return f'-----BEGIN CERTIFICATE-----\n{b64}-----END CERTIFICATE-----\n'


@dataclass(frozen=True)
class SignerInfo:
    issuer_der: bytes | None
    serial_der: bytes | None
    subject_key_id: bytes | None
    digest_alg_oid: str

    @property
    def digest_alg_name(self) -> str:
        return DIGEST_ALG_NAMES.get(self.digest_alg_oid, self.digest_alg_oid)


@dataclass(frozen=True)
class Pkcs7SignedData:
    certificates: tuple[X509Certificate, ...]
    signer_infos: tuple[SignerInfo, ...]


@dataclass(frozen=True)
class ValidatedCertChain:
    mode: str  # 'self-signed' or 'chain'
    leaf: X509Certificate
    intermediates: tuple[X509Certificate, ...] = ()
    roots: tuple[X509Certificate, ...] = ()
    catalog_digest_alg: str = ''
    warnings: tuple[str, ...] = field(default_factory=tuple)


def _parse_basic_constraints(ext_value: bytes, critical: bool) -> BasicConstraints:
    seq = _parse_tlv(ext_value, 0)
    if seq.tag != 0x30:
        raise CertValidationError('BasicConstraints extension is not a SEQUENCE')
    is_ca = False
    path_len: int | None = None
    for child in _iter_children(ext_value, seq):
        if child.tag == 0x01:  # BOOLEAN
            raw_bool = child.content(ext_value)
            is_ca = bool(raw_bool and raw_bool[0] != 0)
        elif child.tag == 0x02:  # INTEGER pathLenConstraint
            path_len = _decode_integer(child.content(ext_value))
    return BasicConstraints(critical=critical, is_ca=is_ca, path_len=path_len)


def _parse_key_usage(ext_value: bytes, critical: bool) -> KeyUsage:
    bs = _parse_tlv(ext_value, 0)
    if bs.tag != 0x03:
        raise CertValidationError('KeyUsage extension is not a BIT STRING')
    content = bs.content(ext_value)
    if not content:
        raise CertValidationError('Empty KeyUsage BIT STRING')
    unused_bits = content[0]
    if unused_bits > 7:
        raise CertValidationError(f'Invalid BIT STRING unused_bits={unused_bits} in KeyUsage')
    payload = content[1:]
    total_bits = len(payload) * 8 - unused_bits
    bits: set[str] = set()
    for idx in range(min(total_bits, len(KEY_USAGE_BIT_NAMES))):
        byte_val = payload[idx // 8]
        if byte_val & (0x80 >> (idx % 8)):
            bits.add(KEY_USAGE_BIT_NAMES[idx])
    return KeyUsage(critical=critical, bits=frozenset(bits))


def _parse_eku(ext_value: bytes, critical: bool) -> ExtendedKeyUsage:
    seq = _parse_tlv(ext_value, 0)
    if seq.tag != 0x30:
        raise CertValidationError('ExtendedKeyUsage extension is not a SEQUENCE')
    oids: list[str] = []
    for child in _iter_children(ext_value, seq):
        if child.tag == 0x06:
            oids.append(_decode_oid(child.content(ext_value)))
    return ExtendedKeyUsage(critical=critical, oids=tuple(oids))


def _parse_ski(ext_value: bytes) -> bytes | None:
    tlv = _parse_tlv(ext_value, 0)
    if tlv.tag == 0x04:
        return tlv.content(ext_value)
    return None


def _parse_aki(ext_value: bytes) -> bytes | None:
    seq = _parse_tlv(ext_value, 0)
    if seq.tag != 0x30:
        return None
    for child in _iter_children(ext_value, seq):
        if child.tag == 0x80:  # [0] IMPLICIT KeyIdentifier
            return child.content(ext_value)
    return None


def parse_x509_certificate(der: bytes) -> X509Certificate:
    """Parse a single DER-encoded X.509 certificate."""
    outer = _parse_tlv(der, 0)
    if outer.tag != 0x30:
        raise CertValidationError(f'X.509 certificate must start with SEQUENCE, got 0x{outer.tag:02x}')
    raw_der = outer.raw(der)
    top = _iter_children(der, outer)
    if len(top) < 3 or top[0].tag != 0x30:
        raise CertValidationError('Malformed X.509 Certificate structure')

    tbs = _iter_children(der, top[0])
    sig_alg_oid = _decode_algorithm_oid(der, top[1])

    idx = 0
    version = 1
    if idx < len(tbs) and tbs[idx].tag == 0xA0:
        v_children = _iter_children(der, tbs[idx])
        if v_children and v_children[0].tag == 0x02:
            version = _decode_integer(v_children[0].content(der)) + 1
        idx += 1

    if idx + 5 >= len(tbs):
        raise CertValidationError('Truncated X.509 TBSCertificate fields')

    serial_tlv = tbs[idx]
    if serial_tlv.tag != 0x02:
        raise CertValidationError('X.509 serialNumber is not an INTEGER')
    serial_der = serial_tlv.content(der)
    idx += 1

    # tbs signature algorithm
    idx += 1

    issuer_tlv = tbs[idx]
    issuer_der = issuer_tlv.raw(der)
    issuer_summary = _decode_name_summary(der, issuer_tlv)
    idx += 1

    validity_tlv = tbs[idx]
    validity_children = _iter_children(der, validity_tlv)
    if len(validity_children) != 2:
        raise CertValidationError('Malformed X.509 Validity sequence')
    not_before = _decode_x509_time(validity_children[0].tag, validity_children[0].content(der))
    not_after = _decode_x509_time(validity_children[1].tag, validity_children[1].content(der))
    idx += 1

    subject_tlv = tbs[idx]
    subject_der = subject_tlv.raw(der)
    subject_summary = _decode_name_summary(der, subject_tlv)
    idx += 1

    # subjectPublicKeyInfo
    idx += 1

    basic_constraints: BasicConstraints | None = None
    key_usage: KeyUsage | None = None
    extended_key_usage: ExtendedKeyUsage | None = None
    subject_key_id: bytes | None = None
    authority_key_id: bytes | None = None

    while idx < len(tbs):
        field_tlv = tbs[idx]
        idx += 1
        if field_tlv.tag != 0xA3:
            continue
        ext_wrapper = _iter_children(der, field_tlv)
        if not ext_wrapper or ext_wrapper[0].tag != 0x30:
            continue
        for ext_tlv in _iter_children(der, ext_wrapper[0]):
            if ext_tlv.tag != 0x30:
                continue
            ext_parts = _iter_children(der, ext_tlv)
            if len(ext_parts) < 2 or ext_parts[0].tag != 0x06:
                continue
            ext_oid = _decode_oid(ext_parts[0].content(der))
            critical = False
            if len(ext_parts) >= 3 and ext_parts[1].tag == 0x01:
                b = ext_parts[1].content(der)
                critical = bool(b and b[0] != 0)
                val_tlv = ext_parts[2]
            else:
                val_tlv = ext_parts[1]
            if val_tlv.tag != 0x04:
                continue
            ext_val = val_tlv.content(der)
            if ext_oid == OID_BASIC_CONSTRAINTS:
                basic_constraints = _parse_basic_constraints(ext_val, critical)
            elif ext_oid == OID_KEY_USAGE:
                key_usage = _parse_key_usage(ext_val, critical)
            elif ext_oid == OID_EXT_KEY_USAGE:
                extended_key_usage = _parse_eku(ext_val, critical)
            elif ext_oid == OID_SUBJECT_KEY_ID:
                subject_key_id = _parse_ski(ext_val)
            elif ext_oid == OID_AUTHORITY_KEY_ID:
                authority_key_id = _parse_aki(ext_val)

    return X509Certificate(
        raw_der=raw_der,
        version=version,
        serial_der=serial_der,
        signature_alg_oid=sig_alg_oid,
        issuer_der=issuer_der,
        subject_der=subject_der,
        issuer_summary=issuer_summary,
        subject_summary=subject_summary,
        not_before=not_before,
        not_after=not_after,
        basic_constraints=basic_constraints,
        key_usage=key_usage,
        extended_key_usage=extended_key_usage,
        subject_key_id=subject_key_id,
        authority_key_id=authority_key_id,
    )


def parse_certs_from_pem_or_der(blob: bytes) -> list[X509Certificate]:
    """Parse one or more certificates from PEM text or a single DER blob."""
    if b'-----BEGIN CERTIFICATE-----' in blob:
        text = blob.decode('ascii', errors='ignore')
        certs = []
        for m in PEM_CERT_RE.finditer(text):
            certs.append(parse_x509_certificate(base64.b64decode(m.group(1))))
        if not certs:
            raise CertValidationError('No certificates found in PEM input')
        return certs
    return [parse_x509_certificate(blob)]


def parse_pkcs7_signed_data(data: bytes) -> Pkcs7SignedData:
    """Parse DER/BER PKCS#7 / CMS SignedData (e.g., Windows .cat catalog file)."""
    outer = _parse_tlv(data, 0)
    if outer.tag != 0x30:
        raise CertValidationError(f'PKCS#7 ContentInfo must be SEQUENCE, got 0x{outer.tag:02x}')
    ci_children = _iter_children(data, outer)
    if len(ci_children) < 2 or ci_children[0].tag != 0x06:
        raise CertValidationError('Malformed PKCS#7 ContentInfo')
    content_type = _decode_oid(ci_children[0].content(data))
    if content_type != OID_PKCS7_SIGNED_DATA:
        raise CertValidationError(f'Expected PKCS#7 signedData ({OID_PKCS7_SIGNED_DATA}), got {content_type}')
    if ci_children[1].tag != 0xA0:
        raise CertValidationError('PKCS#7 ContentInfo missing [0] content')

    sd_wrapper = _iter_children(data, ci_children[1])
    if not sd_wrapper or sd_wrapper[0].tag != 0x30:
        raise CertValidationError('Malformed PKCS#7 SignedData')
    sd_children = _iter_children(data, sd_wrapper[0])
    if len(sd_children) < 4:
        raise CertValidationError('Truncated PKCS#7 SignedData')

    # SignedData ::= SEQUENCE {
    #   version INTEGER,
    #   digestAlgorithms SET OF AlgorithmIdentifier,
    #   encapContentInfo SEQUENCE,
    #   certificates [0] IMPLICIT CertificateSet OPTIONAL,
    #   crls [1] IMPLICIT RevocationInfoChoices OPTIONAL,
    #   signerInfos SET OF SignerInfo
    # }
    certs: list[X509Certificate] = []
    signer_infos: list[SignerInfo] = []

    for child in sd_children[3:]:
        if child.tag == 0xA0:  # [0] IMPLICIT certificates
            for cert_tlv in _iter_children(data, child):
                if cert_tlv.tag == 0x30:  # X.509 Certificate (skip attribute certs)
                    certs.append(parse_x509_certificate(cert_tlv.raw(data)))
        elif child.tag == 0x31:  # SET OF SignerInfo
            for si_tlv in _iter_children(data, child):
                if si_tlv.tag != 0x30:
                    continue
                si_parts = _iter_children(data, si_tlv)
                if len(si_parts) < 3:
                    continue
                sid_tlv = si_parts[1]
                issuer_der: bytes | None = None
                serial_der: bytes | None = None
                ski: bytes | None = None
                if sid_tlv.tag == 0x30:  # IssuerAndSerialNumber
                    ias = _iter_children(data, sid_tlv)
                    if len(ias) >= 2 and ias[1].tag == 0x02:
                        issuer_der = ias[0].raw(data)
                        serial_der = ias[1].content(data)
                elif sid_tlv.tag == 0x80:  # [0] SubjectKeyIdentifier
                    ski = sid_tlv.content(data)
                digest_oid = _decode_algorithm_oid(data, si_parts[2])
                signer_infos.append(SignerInfo(issuer_der, serial_der, ski, digest_oid))

    return Pkcs7SignedData(certificates=tuple(certs), signer_infos=tuple(signer_infos))


def _match_signer_cert(
    certs: tuple[X509Certificate, ...],
    signer: SignerInfo,
) -> X509Certificate | None:
    if signer.issuer_der is not None and signer.serial_der is not None:
        # Compare integer value so leading-zero padding nuances cannot cause false misses.
        target_serial = _decode_integer(signer.serial_der)
        for c in certs:
            if c.issuer_der == signer.issuer_der and _decode_integer(c.serial_der) == target_serial:
                return c
    if signer.subject_key_id is not None:
        for c in certs:
            if c.subject_key_id == signer.subject_key_id:
                return c
    return None


def _validate_leaf_cert(leaf: X509Certificate, now: datetime, warnings: list[str]) -> None:
    label = f'{leaf.subject_summary or "<unnamed>"} (SHA-1 {leaf.sha1_thumbprint})'

    if now < leaf.not_before:
        raise CertValidationError(
            f'Driver signing certificate {label} is not valid until {leaf.not_before.isoformat()}'
        )
    if now > leaf.not_after:
        raise CertValidationError(
            f'Driver signing certificate {label} expired on {leaf.not_after.isoformat()}'
        )

    bc = leaf.basic_constraints
    ku = leaf.key_usage
    if bc is not None and bc.is_ca:
        if ku is not None and 'keyCertSign' not in ku.bits:
            raise CertValidationError(
                f'Invalid driver signing certificate {label}: Basic Constraints has CA:TRUE '
                f'while Key Usage ({", ".join(sorted(ku.bits)) or "empty"}) omits keyCertSign. '
                f'Windows 7 SP1 SetupAPI/Authenticode rejects this with 0x80096019 '
                f'(TRUST_E_BASIC_CONSTRAINTS). Regenerate with Basic Constraints CA:FALSE '
                f'(see docs/CI-SIGNING.md or Source/scripts/generate-win7-test-cert.py).'
            )
        raise CertValidationError(
            f'Invalid driver signing certificate {label}: end-entity code-signing certificate '
            f'must not have Basic Constraints CA:TRUE (Windows Authenticode rejects CA '
            f'certificates as code signers with 0x80096019 TRUST_E_BASIC_CONSTRAINTS). '
            f'Use Basic Constraints CA:FALSE (or a 2-tier Root CA + CA:FALSE leaf).'
        )

    if ku is not None:
        if 'keyCertSign' in ku.bits:
            raise CertValidationError(
                f'Invalid driver signing certificate {label}: end-entity code-signing '
                f'certificate must not assert Key Usage keyCertSign.'
            )
        if ku.critical and 'digitalSignature' not in ku.bits:
            raise CertValidationError(
                f'Invalid driver signing certificate {label}: critical Key Usage '
                f'({", ".join(sorted(ku.bits)) or "empty"}) must include digitalSignature.'
            )

    eku = leaf.extended_key_usage
    if eku is None or OID_EKU_CODE_SIGNING not in eku.oids:
        found = ', '.join(eku.oids) if eku else 'none'
        raise CertValidationError(
            f'Invalid driver signing certificate {label}: Extended Key Usage ({found}) '
            f'must include Code Signing ({OID_EKU_CODE_SIGNING}).'
        )

    if leaf.signature_alg_oid != '1.2.840.113549.1.1.5':
        warnings.append(
            f'Certificate {label} uses signature algorithm {leaf.signature_alg_name}; '
            f'stock Windows 7 SP1 without KB4474419/KB3033929 requires sha1WithRSAEncryption '
            f'for kernel-mode driver verification.'
        )


def _validate_ca_cert(
    ca: X509Certificate,
    intermediates_below: int,
    now: datetime,
    warnings: list[str],
) -> None:
    role = 'Root CA' if ca.is_self_issued else 'Intermediate CA'
    label = f'{role} {ca.subject_summary or "<unnamed>"} (SHA-1 {ca.sha1_thumbprint})'

    if now < ca.not_before:
        raise CertValidationError(f'{label} is not valid until {ca.not_before.isoformat()}')
    if now > ca.not_after:
        raise CertValidationError(f'{label} expired on {ca.not_after.isoformat()}')

    bc = ca.basic_constraints
    if bc is None or not bc.is_ca:
        raise CertValidationError(
            f'Invalid {label}: CA certificate must have Basic Constraints CA:TRUE.'
        )
    if bc.path_len is not None and intermediates_below > bc.path_len:
        raise CertValidationError(
            f'Invalid {label}: Basic Constraints pathLenConstraint={bc.path_len} exceeded '
            f'({intermediates_below} intermediate CA(s) below).'
        )

    ku = ca.key_usage
    if ku is not None and 'keyCertSign' not in ku.bits:
        raise CertValidationError(
            f'Invalid {label}: Basic Constraints CA:TRUE paired with Key Usage '
            f'({", ".join(sorted(ku.bits)) or "empty"}) missing keyCertSign '
            f'(violates RFC 5280 §4.2.1.3 and causes 0x80096019 TRUST_E_BASIC_CONSTRAINTS).'
        )

    eku = ca.extended_key_usage
    if eku is not None and eku.oids:
        if OID_EKU_CODE_SIGNING not in eku.oids and OID_EKU_ANY not in eku.oids:
            raise CertValidationError(
                f'Invalid {label}: CA Extended Key Usage ({", ".join(eku.oids)}) '
                f'excludes Code Signing ({OID_EKU_CODE_SIGNING}).'
            )

    if ca.signature_alg_oid != '1.2.840.113549.1.1.5':
        warnings.append(
            f'{label} uses signature algorithm {ca.signature_alg_name}; '
            f'stock Windows 7 SP1 without KB4474419/KB3033929 requires sha1WithRSAEncryption.'
        )


def _verify_chain_signatures_with_openssl(
    leaf: X509Certificate,
    intermediates: tuple[X509Certificate, ...],
    root: X509Certificate,
    *,
    attime: datetime | None = None,
) -> None:
    """Cryptographically verify a Mode 2 (Root CA -> [Intermediate] -> Leaf) chain."""
    openssl = shutil.which('openssl')
    if not openssl:
        return
    with tempfile.TemporaryDirectory(prefix='vag-cert-verify-') as tmp:
        td = Path(tmp)
        root_pem = td / 'root.pem'
        leaf_pem = td / 'leaf.pem'
        root_pem.write_text(root.pem, encoding='ascii')
        leaf_pem.write_text(leaf.pem, encoding='ascii')
        cmd = [openssl, 'verify', '-purpose', 'any', '-CAfile', str(root_pem)]
        if attime is not None:
            cmd += ['-attime', str(int(attime.timestamp()))]
        if intermediates:
            inter_pem = td / 'inter.pem'
            inter_pem.write_text(''.join(c.pem for c in intermediates), encoding='ascii')
            cmd += ['-untrusted', str(inter_pem)]
        cmd.append(str(leaf_pem))
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            detail = (res.stderr or res.stdout).strip()
            # OpenSSL 3+ with DEFAULT:@SECLEVEL=2 rejects SHA-1 chains as "too weak";
            # retry with -auth_level 0 only on that error so LibreSSL (no -auth_level) stays clean.
            if 'too weak' in detail.lower() or 'digest algorithm' in detail.lower():
                retry_cmd = [cmd[0], 'verify', '-auth_level', '0', *cmd[2:]]
                retry = subprocess.run(retry_cmd, capture_output=True, text=True)
                if retry.returncode == 0:
                    return
                detail = (retry.stderr or retry.stdout).strip() or detail
            raise CertValidationError(
                f'Cryptographic chain verification failed for {leaf.subject_summary}: {detail}'
            )


def validate_cert_chain(
    leaf: X509Certificate,
    all_certs: tuple[X509Certificate, ...],
    *,
    catalog_digest_alg: str = '',
    expected_digest_alg: str = 'sha1',
    strict_digest_alg: bool = False,
    now: datetime | None = None,
    verify_chain_crypto: bool = True,
) -> ValidatedCertChain:
    """Validate a leaf signer certificate and its embedded CA chain (if non-self-signed)."""
    check_time = now or datetime.now(timezone.utc)
    warnings: list[str] = []

    _validate_leaf_cert(leaf, check_time, warnings)

    if catalog_digest_alg and expected_digest_alg and catalog_digest_alg != expected_digest_alg:
        if expected_digest_alg == 'sha1':
            msg = (
                f'Catalog signature digest algorithm is {catalog_digest_alg}; '
                f'stock Windows Vista / 7 SP1 requires /fd sha1 catalog signatures.'
            )
        else:
            msg = (
                f'Catalog signature digest algorithm is {catalog_digest_alg}; '
                f'expected /fd {expected_digest_alg}.'
            )
        if strict_digest_alg:
            raise CertValidationError(msg)
        warnings.append(msg)

    if leaf.is_self_issued:
        return ValidatedCertChain(
            mode='self-signed',
            leaf=leaf,
            intermediates=(),
            roots=(),
            catalog_digest_alg=catalog_digest_alg,
            warnings=tuple(warnings),
        )

    # Mode 2: walk issuing CA chain from leaf to a self-signed Root CA.
    intermediates: list[X509Certificate] = []
    seen = {leaf.sha256_thumbprint}
    current = leaf
    root: X509Certificate | None = None

    while True:
        candidates = [
            c for c in all_certs
            if c.subject_der == current.issuer_der and c.sha256_thumbprint not in seen
        ]
        if not candidates:
            raise CertValidationError(
                f'Incomplete certificate chain for {leaf.subject_summary} '
                f'(SHA-1 {leaf.sha1_thumbprint}): missing issuing CA '
                f'"{current.issuer_summary}" in catalog PKCS#7. Embed the full CA chain '
                f'in the signing PFX or use a self-signed end-entity test certificate.'
            )
        # Prefer AKI->SKI match when available
        parent = candidates[0]
        if current.authority_key_id is not None:
            for cand in candidates:
                if cand.subject_key_id == current.authority_key_id:
                    parent = cand
                    break

        seen.add(parent.sha256_thumbprint)
        if parent.is_self_issued:
            root = parent
            break
        intermediates.append(parent)
        current = parent

    # Validate each intermediate CA and the self-signed Root CA
    for depth_idx, inter in enumerate(intermediates):
        _validate_ca_cert(inter, intermediates_below=depth_idx, now=check_time, warnings=warnings)
    assert root is not None
    _validate_ca_cert(root, intermediates_below=len(intermediates), now=check_time, warnings=warnings)

    if verify_chain_crypto:
        _verify_chain_signatures_with_openssl(leaf, tuple(intermediates), root, attime=now)

    return ValidatedCertChain(
        mode='chain',
        leaf=leaf,
        intermediates=tuple(intermediates),
        roots=(root,),
        catalog_digest_alg=catalog_digest_alg,
        warnings=tuple(warnings),
    )


def validate_catalog_file(
    cat_path: Path,
    *,
    now: datetime | None = None,
    verify_chain_crypto: bool = True,
    expected_digest_alg: str = 'sha1',
    strict_digest_alg: bool = False,
) -> ValidatedCertChain:
    """Parse and validate the PKCS#7 signature and embedded cert(s) of a .cat file."""
    if not cat_path.is_file():
        raise CertValidationError(f'Catalog file not found: {cat_path}')
    data = cat_path.read_bytes()
    if len(data) < 64:
        raise CertValidationError(f'Catalog file is too small to be signed: {cat_path}')

    p7 = parse_pkcs7_signed_data(data)
    if not p7.signer_infos:
        raise CertValidationError(f'Catalog file {cat_path} is unsigned (no PKCS#7 SignerInfo)')
    if not p7.certificates:
        raise CertValidationError(f'Catalog file {cat_path} embeds no X.509 certificates')

    primary_signer = p7.signer_infos[0]
    leaf = _match_signer_cert(p7.certificates, primary_signer)
    if leaf is None:
        raise CertValidationError(
            f'Catalog file {cat_path} SignerInfo does not match any embedded certificate '
            f'({len(p7.certificates)} embedded)'
        )

    return validate_cert_chain(
        leaf,
        p7.certificates,
        catalog_digest_alg=primary_signer.digest_alg_name,
        expected_digest_alg=expected_digest_alg,
        strict_digest_alg=strict_digest_alg,
        now=now,
        verify_chain_crypto=verify_chain_crypto,
    )


def validate_cert_files(
    cert_paths: list[Path],
    *,
    now: datetime | None = None,
    verify_chain_crypto: bool = True,
) -> ValidatedCertChain:
    """Validate standalone PEM/DER certificate file(s); first leaf (non-CA or first cert) is signer."""
    certs: list[X509Certificate] = []
    for p in cert_paths:
        certs.extend(parse_certs_from_pem_or_der(p.read_bytes()))
    if not certs:
        raise CertValidationError('No certificates provided')

    # Identify leaf: if multiple certs, find one that is not the issuer of another cert.
    if len(certs) == 1:
        leaf = certs[0]
    else:
        issuers = {c.issuer_der for c in certs if not c.is_self_issued}
        non_issuers = [c for c in certs if c.subject_der not in issuers]
        leaf = non_issuers[0] if len(non_issuers) == 1 else certs[0]

    return validate_cert_chain(
        leaf,
        tuple(certs),
        now=now,
        verify_chain_crypto=verify_chain_crypto,
    )


def main() -> int:
    import argparse
    import sys

    parser = argparse.ArgumentParser(description='Validate Windows 7 driver .cat or .cer/.crt certificate(s)')
    parser.add_argument('files', nargs='+', type=Path, help='One .cat file or one/more .cer/.crt/.pem files')
    args = parser.parse_args()

    try:
        if len(args.files) == 1 and args.files[0].suffix.lower() == '.cat':
            res = validate_catalog_file(args.files[0])
        else:
            res = validate_cert_files(args.files)
    except CertValidationError as exc:
        print(f'FAIL: {exc}', file=sys.stderr)
        return 1

    for w in res.warnings:
        print(f'WARN: {w}', file=sys.stderr)
    print(
        f'OK: mode={res.mode} leaf="{res.leaf.subject_summary}" '
        f'sha1={res.leaf.sha1_thumbprint} sigalg={res.leaf.signature_alg_name}'
        + (f' cat_digest={res.catalog_digest_alg}' if res.catalog_digest_alg else '')
        + (f' roots={len(res.roots)} intermediates={len(res.intermediates)}' if res.mode == 'chain' else '')
    )
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
