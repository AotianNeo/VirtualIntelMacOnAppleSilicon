#!/usr/bin/env python3
"""Build a universal or single-architecture SMJobBless helper with reciprocal trust.

The USB helper links the pinned static libusb and usbredir libraries.
This script stages the helper in the app without installing it.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import ssl
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_signing
import build_usb_deps
import build_freshness as freshness

LABEL = 'com.mac.virtualintelmac.usb-helper'
UNIVERSAL = ('arm64', 'x86_64')


def _legacy_signing_policy(source, identity, app_id, label):
    """Adapt ChimeraVM's resolve_identity-only signer to reciprocal SMJobBless trust."""
    if identity is None:
        identity = os.environ.get('VIM_CODESIGN_IDENTITY', 'local')
    if identity in ('', '-'):
        raise RuntimeError('Privileged helpers require a persistent signing identity')
    if identity.lower() == 'local':
        subprocess.run([sys.executable, str(source/'scripts/setup-development-signing.py')], check=True)
        identity = plistlib.loads((source/'Build/DevelopmentSigning.plist').read_bytes())['Identity']
    else:
        identity = build_signing.resolve_identity(source, identity)
    listing = subprocess.check_output(['security', 'find-identity', '-v', '-p', 'codesigning'], text=True)
    entries = re.findall(r'^\s*\d+\)\s+([a-fA-F0-9]{40})\s+"(.*)"\s*$', listing, re.M)
    count = re.search(r'^\s*(\d+) valid identities found\s*$', listing, re.M)
    if count and len(entries) != int(count[1]):
        raise RuntimeError('Cannot parse the list of valid signing identities')
    by_hash = re.fullmatch(r'[a-fA-F0-9]{40}', identity)
    matches = {fp.upper() for fp, cn in entries
               if (fp.upper() == identity.upper() if by_hash else cn == identity)}
    if len(matches) != 1:
        raise RuntimeError('Select one unambiguous codesigning identity for the helper.')
    fingerprint = matches.pop()

    # Bind the certificate metadata to the exact leaf selected for codesign.
    listing = subprocess.check_output(['security', 'find-certificate', '-a', '-Z', '-p'], text=True)
    for pem in re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', listing, re.S):
        if hashlib.sha1(ssl.PEM_cert_to_DER_cert(pem)).hexdigest().upper() == fingerprint:
            break
    else:
        raise RuntimeError('Cannot find the selected signing certificate')
    info = subprocess.check_output(['openssl', 'x509', '-noout', '-subject', '-issuer',
                                    '-nameopt', 'RFC2253,utf8,-esc_msb'], input=pem+'\n', text=True)
    names = dict(re.findall(r'^(subject|issuer)\s*=\s*(.+)$', info, re.M))

    def fields(name):
        result = {}
        for key, value in re.findall(r'(?:^|[,+])(\w+)=((?:\\.|[^\\,+])*)', name):
            if key in result and key in ('CN', 'OU', 'O'):
                raise RuntimeError('Ambiguous signing certificate subject or issuer')
            result[key] = re.sub(r'\\(.)', r'\1', value)
        if not result.get('CN'):
            raise RuntimeError('Missing signing certificate subject or issuer')
        return result

    subject, issuer = fields(names.get('subject', '')), fields(names.get('issuer', ''))
    if not by_hash and subject['CN'] != identity:
        raise RuntimeError('Signing identity name does not match the certificate subject CN')
    # Match the Apple certificate class and team across renewals. Pin local
    # certificates (including self-signed names resembling Apple IDs) by leaf.
    apple_classes = {
        'Developer ID Application': ('Developer ID Certification Authority', 6, 13),
        'Apple Development': ('Apple Worldwide Developer Relations Certification Authority', 1, 12),
        'Apple Distribution': ('Apple Worldwide Developer Relations Certification Authority', 1, None),
    }
    apple_class = apple_classes.get(subject['CN'].partition(': ')[0]) if issuer != subject else None
    sign_cmd = ['codesign', '--force', '--sign', fingerprint]
    if apple_class:
        authority, intermediate, leaf = apple_class
        team = subject.get('OU', '')
        if (issuer['CN'] != authority or issuer.get('O') != 'Apple Inc.'
                or not re.fullmatch(r'[A-Z0-9]{10}', team)):
            raise RuntimeError('Invalid Apple signing certificate issuer or Team ID')
        sign_cmd.extend(['--options', 'runtime', '--timestamp'])
    else:
        sign_cmd.append('--timestamp=none')

    def requirement(identifier):
        if not re.fullmatch(r'[A-Za-z0-9.-]+', identifier):
            raise RuntimeError('Invalid application or helper identifier')
        if apple_class and leaf is not None:
            return (f'anchor apple generic and identifier "{identifier}" and '
                    f'certificate 1[field.1.2.840.113635.100.6.2.{intermediate}] /* exists */ and '
                    f'certificate leaf[field.1.2.840.113635.100.6.1.{leaf}] /* exists */ and '
                    f'certificate leaf[subject.OU] = "{team}"')
        return f'identifier "{identifier}" and certificate leaf = H"{fingerprint}"'

    return requirement(app_id), requirement(label), sign_cmd


def _signing_policy(source, identity, app_id, label):
    if not hasattr(build_signing, 'resolve_certificate'):
        return _legacy_signing_policy(source, identity, app_id, label)
    cert = build_signing.resolve_certificate(source, identity)
    client, helper = build_signing.build_smjobbless_requirements(app_id, label, cert)
    return client, helper, build_signing.codesign_flags(cert)


def static_archive_hash(path):
    """Hash every archive member's name/code, not ar's build-host metadata.

    Darwin ranlib refreshes the symbol-table timestamp during make install.
    Hashing that timestamp caused a needless admin-helper upgrade even when
    the linked code had not changed. Member payloads remain fully covered.
    """
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        if stream.read(8) != b'!<arch>\n':
            raise RuntimeError(f'Expected a thin static archive: {path}')
        while header := stream.read(60):
            if len(header) != 60 or header[58:] != b'`\n':
                raise RuntimeError(f'Invalid static archive header: {path}')
            try:
                length = int(header[48:58])
            except ValueError as error:
                raise RuntimeError(f'Invalid static archive member size: {path}') from error
            if length < 0:
                raise RuntimeError(f'Invalid static archive member size: {path}')
            payload = stream.read(length)
            if len(payload) != length or (length % 2 and len(stream.read(1)) != 1):
                raise RuntimeError(f'Truncated static archive: {path}')
            digest.update(header[:16])
            digest.update(length.to_bytes(8, 'big'))
            digest.update(payload)
    return digest.digest()


def build(source, app, identity, dependencies=None, kind='usb', archs=UNIVERSAL,
          check_freshness=True):
    if kind not in ('usb', 'network'):
        raise ValueError('Unknown privileged service')
    archs = tuple(archs)
    if not archs or len(set(archs)) != len(archs) or any(arch not in UNIVERSAL for arch in archs):
        raise ValueError('Select one or both of arm64 and x86_64 without duplicates')
    label = LABEL if kind == 'usb' else 'com.mac.virtualintelmac.network-helper'
    folder = source/('USBHelper' if kind == 'usb' else 'NetworkHelper')
    token = kind.upper()
    app_id = plistlib.loads((app/'Contents/Info.plist').read_bytes())['CFBundleIdentifier']
    client_requirement, helper_requirement, sign_cmd = _signing_policy(source, identity, app_id, label)
    arm64_usb = kind == 'usb' and archs == ('arm64',)
    default_deps = 'USBDeps-arm64' if arm64_usb else 'UniversalDependencies'
    deps = Path(dependencies or source/'Build'/default_deps).resolve()
    if kind == 'usb' and check_freshness:
        if arm64_usb:
            deps = build_usb_deps.build_usb_deps(source, deps)
        else:
            deps = freshness.ensure_dependencies(source, deps)
    for arch in (archs if kind == 'usb' else ()):
        for name in ('libusb-1.0.a', 'libusbredirhost.a', 'libusbredirparser.a'):
            if not (deps/arch/'lib'/name).is_file():
                raise RuntimeError(f'Build USB dependencies (including usbredir) for {arch} before packaging: missing {deps/arch/"lib"/name}')
    inputs = [folder/'main.m', folder/f'VIM{kind.title()}Protocol.h', Path(__file__).resolve()] if kind == 'network' else [folder/'main.m', folder/'VIMUSBProtocol.h', folder/'VIMUSBDevicePolicy.h', folder/'VIMUSBPolicyProbe.h', folder/'VIMUSBPluginProbe.h', Path(__file__).resolve()]
    inputs.append(source/'compat/VIMHelperXPC.h')
    digest = hashlib.sha256()
    for path in inputs:
        digest.update(path.read_bytes())
    if kind == 'usb':
        # The installed service statically contains these backends. A source-
        # only handshake otherwise incorrectly accepts an old installed helper
        # after a usbredir/libusb fix, even though the bundled service changed.
        for arch in archs:
            for name in ('libusb-1.0.a', 'libusbredirhost.a', 'libusbredirparser.a'):
                digest.update((arch+'/'+name).encode())
                digest.update(static_archive_hash(deps/arch/'lib'/name))
    digest.update(client_requirement.encode())
    source_hash = digest.hexdigest()
    epoch = os.environ.get('SOURCE_DATE_EPOCH') or subprocess.check_output(
        ['git', '-C', str(source), 'log', '-1', '--format=%ct'], text=True).strip()
    # The source hash, not this display version, is the compatibility handshake.
    version = str(int(epoch))
    destination = app/'Contents/Library/LaunchServices'/label
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='vim-usb-build-') as work:
        work = Path(work)
        (work/f'VIM{token if kind == "usb" else "Network"}Trust.h').write_text(
            f'#define VIM_{token}_CLIENT_REQUIREMENT @'+json.dumps(client_requirement)+'\n'
            f'#define VIM_{token}_SOURCE_HASH @'+json.dumps(source_hash)+'\n')
        helper_info = {
            'CFBundleIdentifier': label, 'CFBundleName': 'ChimeraVM '+('USB' if kind == 'usb' else kind.title())+' Helper',
            'CFBundleVersion': version, 'CFBundleShortVersionString': '1.0',
            'SMAuthorizedClients': [client_requirement],
        }
        if kind == 'usb':
            helper_info['NSRemovableVolumesUsageDescription'] = 'Connect the USB drive you selected to your virtual machine.'
        (work/'Info.plist').write_bytes(plistlib.dumps(helper_info))
        (work/'Launchd.plist').write_bytes(plistlib.dumps({
            'Label': label, 'MachServices': {label: True}, 'UserName': 'root',
            'ProgramArguments': ['/Library/PrivilegedHelperTools/'+label],
            'AssociatedBundleIdentifiers': [app_id],
        }))
        slices = []
        for arch in archs:
            prefix = deps/arch
            output = work/arch
            libraries = [str(prefix/'lib/libusbredirhost.a'), str(prefix/'lib/libusbredirparser.a'), str(prefix/'lib/libusb-1.0.a')] if kind == 'usb' else ['-framework', 'vmnet']
            subprocess.run(['xcrun', 'clang', '-arch', arch, '-mmacosx-version-min=11.0',
                '-O2', '-fobjc-arc', '-fmodules', '-Wall', '-Wextra',
                '-I'+str(work), '-I'+str(prefix/'include/libusb-1.0'), '-I'+str(prefix/'include'),
                str(folder/'main.m'), *libraries,
                '-framework', 'Foundation', '-framework', 'Security', '-framework', 'IOKit',
                '-framework', 'CoreFoundation', *(['-lbsm'] if kind == 'usb' else []),
                '-Wl,-sectcreate,__TEXT,__info_plist,'+str(work/'Info.plist'),
                '-Wl,-sectcreate,__TEXT,__launchd_plist,'+str(work/'Launchd.plist'),
                '-o', str(output)], check=True)
            slices.append(output)
        if len(slices) == 1:
            shutil.copyfile(slices[0], destination)
        else:
            subprocess.run(['lipo', '-create', *map(str, slices), '-output', str(destination)], check=True)
    destination.chmod(0o755)
    subprocess.run([*sign_cmd, '--identifier', label, str(destination)], check=True)
    subprocess.run(['codesign', '--verify', '--strict', '-R', '='+helper_requirement, str(destination)], check=True)
    info_path = app/'Contents/Info.plist'
    info = plistlib.loads(info_path.read_bytes())
    info.setdefault('SMPrivilegedExecutables', {})[label] = helper_requirement
    info['VIM'+('USB' if kind == 'usb' else 'Network')+'HelperSourceHash'] = source_hash
    info_path.write_bytes(plistlib.dumps(info))
    if kind == 'usb':
        build_usb_deps.stage_usb_licenses(source, app, deps)
    result = {'Protocol': 2, 'SourceHash': source_hash, 'SigningRequirement': helper_requirement, 'Version': version}
    receipt_path = app/'Contents/Resources/Runtime/Packaging.plist'
    if receipt_path.is_file():
        receipt = plistlib.loads(receipt_path.read_bytes())
        receipt['USBHelper' if kind == 'usb' else 'NetworkHelper'] = result
        receipt_path.write_bytes(plistlib.dumps(receipt))
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', required=True, type=Path)
    parser.add_argument('--identity', required=True)
    parser.add_argument('--dependencies', type=Path)
    parser.add_argument('--arch', choices=UNIVERSAL, action='append',
                        help='Build only the selected architecture (default: universal)')
    args = parser.parse_args()
    print(build(Path(__file__).resolve().parents[1], args.app, args.identity, args.dependencies,
                archs=args.arch or UNIVERSAL))
