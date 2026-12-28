#!/usr/bin/env python3
"""Fail closed on incomplete runtime packaging or inconsistent host signing."""
import argparse
import hashlib
import os
from pathlib import Path
import plistlib
import runpy
import struct
import subprocess
import sys

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from build_launch_policy import LAUNCH_MINIMUM, BINARY_MINIMUM


def run(*command):
    return subprocess.check_output(list(map(str, command)), text=True).strip()


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def verify_linkage(path):
    # otool -L includes a dylib's own LC_ID_DYLIB. It is not an imported
    # dependency, and need not be rewritten from its @rpath install name.
    own_ids = {line.strip() for line in run('otool', '-arch', 'all', '-D', path).splitlines()
               if line.strip() and not line.rstrip().endswith(':')}
    for line in run('otool', '-arch', 'all', '-L', path).splitlines():
        if not line.startswith('\t'):
            continue
        dependency = line.strip().split(' (compatibility', 1)[0]
        if dependency not in own_ids and not dependency.startswith(('/System/Library/', '/usr/lib/', '@loader_path/')):
            raise RuntimeError('Unbundled dependency in '+str(path)+': '+dependency)


def verify_unified_firmware(runtime, source, receipt):
    recipe = runpy.run_path(str(source/'scripts/build-unified-efi.py'))
    profiles = recipe['PROFILES']
    record = receipt.get('UnifiedEFI', {})
    image = runtime/'Firmware/Common/EFI.img'
    if (record.get('RuntimeProfileSelection') is not True or record.get('Profiles') != list(profiles)
            or not image.is_file() or record.get('ImageBytes') != image.stat().st_size):
        raise RuntimeError('Release requires one runtime-selected EFI image with all supported OS profiles')
    fat = recipe['FAT32'](recipe['volume'](image))
    selector = fat.read('EFI/BOOT/BOOTx64.efi')
    if not selector.startswith(b'MZ') or selector != fat.read('EFI/OC/OpenCore.efi'):
        raise RuntimeError('Shared EFI boot paths do not contain the same selector')
    if fat.read('.contentVisibility') != b'Disabled\n':
        raise RuntimeError('Shared EFI must exclude its own launcher from the guest OS picker')
    total = 0
    for guest in profiles:
        directory = runtime/'Firmware'/guest
        if (directory/'EFI.img').exists() or (directory/'EFI.img').is_symlink():
            raise RuntimeError('Guest firmware must use Common directly, not an EFI copy/alias: '+guest)
        if (directory/'BuildReceipt.plist').exists():
            raise RuntimeError('Build-only firmware receipt in runtime profile: '+guest)
        entries = recipe['files'](fat, fat.directory(['EFI', 'VIM', guest]))
        config = plistlib.loads(entries['config.plist'])
        if not entries['OpenCore.efi'].startswith(b'MZ') or config['Misc']['Boot']['ShowPicker']:
            raise RuntimeError('A shared EFI profile is missing its quiet native loader: '+guest)
        total += sum(map(len, entries.values()))
    if total != record.get('ProfileBytes'):
        raise RuntimeError('Shared EFI profile inventory differs from the packaging output')


def verify_opengl_runtime(runtime, source, receipt):
    """Verify the installed-guest inputs, not a boot/conformance claim."""
    guests = {'leopard': (10, 5, 0), 'snowleopard': (10, 6, 0), 'lion': (10, 7, 0),
              'mountainlion': (10, 8, 0), 'mavericks': (10, 9, 0), 'yosemite': (10, 10, 0),
              'elcapitan': (10, 11, 0), 'sierra': (10, 12, 0), 'highsierra': (10, 13, 0)}
    records = receipt.get('OpenGLGuests', {})
    if set(records) != set(guests):
        raise RuntimeError('Release requires OpenGL guest support for every version from Leopard through High Sierra')
    verify = runpy.run_path(str(source/'scripts/package-opengl-guest-support.py'))['verify']
    check_minimum = runpy.run_path(str(source/'scripts/package-app-runtime.py'))['require_macos_11']
    executor = runtime/'bin/libVIMPassthroughOpenGLHost.dylib'
    executor_hash = digest(executor)
    quiet_code_hash = digest(runtime/'Firmware/Common/CODE.fd')
    dual = {'GLEngine', 'libVIMPassthroughOpenGL.dylib', 'VMsvga2GA.plugin/Contents/MacOS/VMsvga2GA'}
    magics = {b'\xca\xfe\xba\xbe', b'\xca\xfe\xba\xbf', b'\xcf\xfa\xed\xfe',
              b'\xce\xfa\xed\xfe', b'\xfe\xed\xfa\xcf', b'\xfe\xed\xfa\xce'}
    for guest, minimum in guests.items():
        record = records[guest]
        support = runtime/'OpenGLGuests'/guest
        manifest = verify(support, source)
        if manifest.get('RequiresGuestDeveloperTools') is not False:
            raise RuntimeError('Guest support receipt mismatch: '+guest)
        if record.get('HostExecutorPackagedSHA256') != executor_hash:
            raise RuntimeError('OpenGL host executor checksum mismatch: '+guest)
        directory = runtime/'Firmware'/guest
        firmware = record.get('Firmware', {})
        if (firmware.get('Guest') != guest or firmware.get('Quiet') is not True
                or firmware.get('AppOwnedReadOnlyEFI') is not True
                or firmware.get('InstallerGraphicsPolicy') != 'selected-apple-installer-root'):
            raise RuntimeError('Guest requires one quiet installed-system-aware EFI: '+guest)
        actual = {'EFI.img':digest(runtime/'Firmware/Common/EFI.img'),
                  'CODE.fd':digest(directory/'CODE.fd' if (directory/'CODE.fd').exists() else runtime/'Firmware/Common/CODE.fd'),
                  'VARS.fd':digest(directory/'VARS.fd')}
        expected_files = firmware.get('Files', {})
        files_match = (all(expected_files.get(name) == actual[name] for name in ('CODE.fd', 'VARS.fd'))
                       if receipt.get('UnifiedEFI') else expected_files == actual)
        if (not files_match or record.get('EFIImageSHA256') != actual['EFI.img']
                or actual['CODE.fd'] != quiet_code_hash):
            raise RuntimeError('Guest firmware checksum or quiet CODE mismatch: '+guest)
        for name in manifest['Files']:
            path = support/name
            if name == 'GLEngine' and b'VIMRosettaCodeUpdateProbe' in path.read_bytes():
                raise RuntimeError('Research-only Rosetta code-cache fixture in packaged guest renderer: '+guest)
            if path.is_symlink():
                raise RuntimeError('Unexpected guest support symlink: '+guest+'/'+name)
            with path.open('rb') as stream:
                executable = stream.read(4) in magics
            if not executable:
                continue
            if guest == 'leopard' and name == 'leopard-smbfs':
                # verify(support) above already checks the genuine i386
                # MH_OBJECT, period ABI and SMB bundle contract. Darwin9's
                # kernel object has no userspace deployment load command or
                # modern signature; requiring either would reject valid code.
                continue
            pair = name in dual or (guest == 'leopard' and name == 'opengl-installer-automation.dylib')
            # Both period Samba pairs are 32-bit userspace programs. Snow's
            # x86_64 kernel still runs them, and smbd loads its matching i386
            # Directory Services bundle in-process.
            native_smb = guest in ('leopard', 'snowleopard') and name in (
                guest+'-smbd', guest+'-odsam.dylib')
            expected = {'i386'} if native_smb else {'x86_64', 'i386'} if pair else {'x86_64'}
            if set(run('lipo', '-archs', path).split()) != expected:
                raise RuntimeError('Wrong guest architectures: '+guest+'/'+name)
            check_minimum(path, minimum)
            signature = ['codesign', '--verify', '--strict']
            if name == 'VMsvga2GA.plugin/Contents/MacOS/VMsvga2GA':
                # The bootstrap assembles this plugin from two independently
                # manifest-sealed inputs (Mach-O and Info.plist), not the old
                # build directory's resource envelope. Verify the unchanged
                # executable signature/entitlements without that envelope.
                signature.append('--ignore-resources')
            run(*signature, path)
            verify_linkage(path)


# VIM_USB_SERVICE is an installed launchd service name. ChimeraVM retained
# this identifier when its app bundle and executable were renamed.
USB_HELPER_LABEL = 'com.mac.virtualintelmac.usb-helper'
LEGACY_USB_HELPER_LABEL = 'com.hongyus.virtualaeroglass.usb-helper'
REQUIRED_USB_LICENSES = (
    'libusb-LGPL-2.1.txt',
    'usbredir-LGPL-2.1.txt',
    'QEMU-GPL-2.0.txt',
    'THIRD_PARTY_NOTICES.md',
)


def _extract_macho_section_from_slice(
    data: bytes,
    offset: int,
    size: int,
    segment: bytes,
    section: bytes,
) -> bytes:
    if offset < 0 or size < 28 or offset + size > len(data):
        raise RuntimeError('Truncated Mach-O slice')
    magic = struct.unpack_from('>I', data, offset)[0]
    if magic == 0xFEEDFACF:
        endian, is_64, hdr_size = '>', True, 32
    elif magic == 0xCFFAEDFE:
        endian, is_64, hdr_size = '<', True, 32
    elif magic == 0xFEEDFACE:
        endian, is_64, hdr_size = '>', False, 28
    elif magic == 0xCEFAEDFE:
        endian, is_64, hdr_size = '<', False, 28
    else:
        raise RuntimeError(f'Unsupported Mach-O magic 0x{magic:08x}')

    if size < hdr_size:
        raise RuntimeError('Truncated Mach-O header')
    ncmds, sizeofcmds = struct.unpack_from(endian + 'II', data, offset + 16)
    cmd_end = offset + hdr_size + sizeofcmds
    if cmd_end > offset + size:
        raise RuntimeError('Mach-O load commands extend beyond slice')

    seg_cmd = 0x19 if is_64 else 0x01
    seg_hdr_size = 72 if is_64 else 56
    sect_size = 80 if is_64 else 68
    nsects_off = 64 if is_64 else 48

    pos = offset + hdr_size
    for _ in range(ncmds):
        if pos + 8 > cmd_end:
            raise RuntimeError('Truncated Mach-O load command')
        cmd, cmdsize = struct.unpack_from(endian + 'II', data, pos)
        if cmdsize < 8 or pos + cmdsize > cmd_end:
            raise RuntimeError('Invalid Mach-O load command size')
        if cmd == seg_cmd and cmdsize >= seg_hdr_size:
            segname = data[pos + 8:pos + 24].split(b'\x00', 1)[0]
            if segname == segment:
                nsects = struct.unpack_from(endian + 'I', data, pos + nsects_off)[0]
                if seg_hdr_size + nsects * sect_size > cmdsize:
                    raise RuntimeError('Mach-O sections overflow segment load command')
                for idx in range(nsects):
                    spos = pos + seg_hdr_size + idx * sect_size
                    sectname = data[spos:spos + 16].split(b'\x00', 1)[0]
                    s_segname = data[spos + 16:spos + 32].split(b'\x00', 1)[0]
                    if sectname == section and s_segname == segment:
                        if is_64:
                            sec_len, sec_off = struct.unpack_from(endian + 'QI', data, spos + 40)
                        else:
                            sec_len, sec_off = struct.unpack_from(endian + 'II', data, spos + 36)
                        if sec_off + sec_len > size:
                            raise RuntimeError(
                                f'Mach-O section {segment.decode()},{section.decode()} out of bounds'
                            )
                        return data[offset + sec_off:offset + sec_off + sec_len]
        pos += cmdsize
    raise RuntimeError(f'Missing Mach-O section {segment.decode()},{section.decode()}')


def extract_macho_section_plist(path: Path, segment: str, section: str) -> dict:
    """Extract and parse an embedded plist section from a thin or universal Mach-O binary."""
    data = path.read_bytes()
    if len(data) < 8:
        raise RuntimeError(f'Invalid Mach-O binary (too small): {path}')
    magic = struct.unpack_from('>I', data, 0)[0]
    slices: list[tuple[int, int]] = []
    if magic == 0xCAFEBABE:
        nfat = struct.unpack_from('>I', data, 4)[0]
        if nfat == 0 or 8 + nfat * 20 > len(data):
            raise RuntimeError(f'Invalid universal Mach-O header: {path}')
        for idx in range(nfat):
            _, _, s_off, s_size, _ = struct.unpack_from('>IIIII', data, 8 + idx * 20)
            slices.append((s_off, s_size))
    elif magic == 0xCAFEBABF:
        nfat = struct.unpack_from('>I', data, 4)[0]
        if nfat == 0 or 8 + nfat * 32 > len(data):
            raise RuntimeError(f'Invalid 64-bit universal Mach-O header: {path}')
        for idx in range(nfat):
            _, _, s_off, s_size, _, _ = struct.unpack_from('>IIQQII', data, 8 + idx * 32)
            slices.append((s_off, s_size))
    else:
        slices.append((0, len(data)))

    seg_b = segment.encode('ascii')
    sec_b = section.encode('ascii')
    parsed: dict | None = None
    for s_off, s_size in slices:
        raw = _extract_macho_section_from_slice(data, s_off, s_size, seg_b, sec_b)
        try:
            obj = plistlib.loads(raw)
        except Exception as exc:
            raise RuntimeError(f'Invalid plist in {path} ({segment},{section}): {exc}') from exc
        if not isinstance(obj, dict):
            raise RuntimeError(f'Expected dictionary plist in {path} ({segment},{section})')
        if parsed is None:
            parsed = obj
        elif obj != parsed:
            raise RuntimeError(f'Universal Mach-O slices disagree on ({segment},{section}) in {path}')
    assert parsed is not None
    return parsed


def verify_usb_runtime(app: Path, runtime: Path, *, require_helper: bool = False, forbid_helper: bool = False) -> None:
    """Verify static libusb/usbredir QEMU linkage, usb-redir support, notices, and USB helper policy."""
    import build_usb_deps

    qemu = runtime / 'bin/qemu-system-x86_64'
    if not qemu.is_file():
        raise RuntimeError(f'Missing QEMU executable in runtime: {qemu}')
    build_usb_deps.verify_qemu_linkage(qemu, bundle=app)

    clean_env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': os.environ.get('HOME', '/tmp')}
    usb_help = subprocess.run([str(qemu), '-device', 'usb-redir,help'],
                              env=clean_env, capture_output=True, text=True)
    if usb_help.returncode != 0 or 'chardev' not in (usb_help.stdout + usb_help.stderr):
        raise RuntimeError(f'Packaged QEMU lacks usb-redir support:\n{usb_help.stdout}\n{usb_help.stderr}')

    licenses_dir = app / 'Contents/Resources/Licenses'
    for name in REQUIRED_USB_LICENSES:
        notice = licenses_dir / name
        if not notice.is_file() or not notice.stat().st_size:
            raise RuntimeError(f'Missing required license/notice file in bundle: {notice}')

    info = plistlib.loads((app / 'Contents/Info.plist').read_bytes())
    privileged = info.get('SMPrivilegedExecutables') or {}
    legacy_helper = app / 'Contents/Library/LaunchServices' / LEGACY_USB_HELPER_LABEL
    if legacy_helper.exists() or LEGACY_USB_HELPER_LABEL in privileged:
        raise RuntimeError(f'Legacy USB helper identifier {LEGACY_USB_HELPER_LABEL} found in bundle')

    helper = app / 'Contents/Library/LaunchServices' / USB_HELPER_LABEL
    if helper.exists():
        if forbid_helper:
            raise RuntimeError(f'Unexpected USB helper embedded when forbidden: {helper}')
        app_id = info.get('CFBundleIdentifier')
        if not isinstance(app_id, str) or not app_id.strip():
            raise RuntimeError('App bundle missing CFBundleIdentifier required for SMJobBless verification')
        run('codesign', '--verify', '--strict', helper)
        for dep in build_usb_deps.otool_deps(helper):
            build_usb_deps.reject_dynamic_usb(helper, dep)
            if not build_usb_deps.is_system_dep(dep):
                raise RuntimeError(f'Non-system dependency in privileged USB helper {helper}: {dep}')
        helper_req = privileged.get(USB_HELPER_LABEL)
        if not helper_req or not info.get('VIMUSBHelperSourceHash'):
            raise RuntimeError('Embedded USB helper missing SMPrivilegedExecutables or VIMUSBHelperSourceHash in Info.plist')
        run('codesign', '--verify', '--strict', '-R', '=' + helper_req, helper)

        helper_info = extract_macho_section_plist(helper, '__TEXT', '__info_plist')
        if helper_info.get('CFBundleIdentifier') != USB_HELPER_LABEL:
            raise RuntimeError(
                f"USB helper __info_plist CFBundleIdentifier mismatch: {helper_info.get('CFBundleIdentifier')!r}"
            )
        authorized_clients = helper_info.get('SMAuthorizedClients')
        if (not isinstance(authorized_clients, list) or not authorized_clients
                or not all(isinstance(req, str) and req.strip() for req in authorized_clients)):
            raise RuntimeError('USB helper __info_plist missing non-empty SMAuthorizedClients')
        for client_req in authorized_clients:
            if LEGACY_USB_HELPER_LABEL in client_req:
                raise RuntimeError(f'Legacy USB helper identifier found in SMAuthorizedClients: {client_req}')
            try:
                run('codesign', '--verify', '--strict', '-R', '=' + client_req, app)
            except subprocess.CalledProcessError as exc:
                raise RuntimeError(
                    f'App bundle does not satisfy USB helper SMAuthorizedClients requirement: {client_req}'
                ) from exc

        launchd_plist = extract_macho_section_plist(helper, '__TEXT', '__launchd_plist')
        if launchd_plist.get('Label') != USB_HELPER_LABEL:
            raise RuntimeError(f"USB helper __launchd_plist Label mismatch: {launchd_plist.get('Label')!r}")
        if launchd_plist.get('MachServices') != {USB_HELPER_LABEL: True}:
            raise RuntimeError(
                f"USB helper __launchd_plist MachServices mismatch: {launchd_plist.get('MachServices')!r}"
            )
        expected_prog_args = ['/Library/PrivilegedHelperTools/' + USB_HELPER_LABEL]
        if launchd_plist.get('ProgramArguments') != expected_prog_args:
            raise RuntimeError(
                f"USB helper __launchd_plist ProgramArguments mismatch: {launchd_plist.get('ProgramArguments')!r}"
            )
        if launchd_plist.get('AssociatedBundleIdentifiers') != [app_id]:
            raise RuntimeError(
                'USB helper __launchd_plist AssociatedBundleIdentifiers mismatch: '
                f"{launchd_plist.get('AssociatedBundleIdentifiers')!r} (expected {[app_id]!r})"
            )
    else:
        if require_helper:
            raise RuntimeError(f'Required privileged USB helper missing: {helper}')
        if USB_HELPER_LABEL in privileged or 'VIMUSBHelperSourceHash' in info:
            raise RuntimeError('Bundle omits USB helper binary but retains SMPrivilegedExecutables or VIMUSBHelperSourceHash')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', type=Path, required=True)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--configuration', choices=('Release', 'Debug'), required=True)
    parser.add_argument('--usb-helper', choices=('auto', 'require', 'skip'), default='auto',
                        help='USB helper expectation for ChimeraVM arm64 bundles')
    args = parser.parse_args()
    app = args.app
    runtime = app/'Contents/Resources/Runtime'
    if (runtime/'ResearchRuntime.plist').exists():
        raise RuntimeError('A research-only app cannot be packaged as a release')
    if not (runtime/'Packaging.plist').exists():
        info = plistlib.loads((app/'Contents/Info.plist').read_bytes())
        if info.get('CFBundleIdentifier') != 'com.aotianneo.chimeravm':
            raise RuntimeError('Unexpected ChimeraVM bundle identifier')
        if not info.get('LSMinimumSystemVersion'):
            raise RuntimeError('App bundle is missing LSMinimumSystemVersion')
        run('codesign', '--verify', '--deep', '--strict', app)
        required_bins = [
            app / 'Contents/MacOS/ChimeraVM',
            runtime / 'bin/qemu-system-x86_64',
            runtime / 'bin/qemu-img',
        ]
        optional_bins = [
            runtime / 'libexec/virgl_render_server',
            runtime / 'libexec/swtpm',
            app / 'Contents/Library/LaunchServices' / USB_HELPER_LABEL,
        ]
        for path in required_bins:
            if not path.is_file():
                raise RuntimeError(f'Missing required ChimeraVM binary: {path}')
        for path in required_bins + [p for p in optional_bins if p.exists()]:
            if not path.is_file():
                raise RuntimeError(f'Expected regular ChimeraVM binary: {path}')
            if 'arm64' not in set(run('lipo', '-archs', path).split()):
                raise RuntimeError(f'Expected arm64 architecture in {path}')
            if args.configuration == 'Release':
                entitlements = subprocess.run(['codesign', '-d', '--entitlements', ':-', str(path)],
                                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout
                if b'cross-architecture-support' in entitlements or b'get-task-allow' in entitlements:
                    raise RuntimeError(f'Development/restricted entitlement in shipped executable: {path.name}')
        verify_usb_runtime(app, runtime,
                           require_helper=(args.usb_helper == 'require'),
                           forbid_helper=(args.usb_helper == 'skip'))
        for path in app.rglob('*'):
            if path.is_file() and path.suffix.lower() in ('.p12', '.pfx', '.keychain', '.keychain-db'):
                raise RuntimeError('Private credential file in app: ' + path.name)
        print('Verified: ChimeraVM arm64 app, static QEMU usb-redir linkage, LGPL-2.1/GPLv2 notices, and USB helper policy.')
        return
    receipt = plistlib.loads((runtime/'Packaging.plist').read_bytes())
    info = plistlib.loads((app/'Contents/Info.plist').read_bytes())
    if (info.get('LSMinimumSystemVersion') != LAUNCH_MINIMUM or
            receipt.get('MinimumAppVersion') != LAUNCH_MINIMUM or
            receipt.get('MinimumAppBinaryVersion') != BINARY_MINIMUM or
            receipt.get('MinimumRuntimeVersion') != BINARY_MINIMUM):
        raise RuntimeError('App bundle must launch on 15+ while native app/runtime binaries retain 11.0 compatibility')
    runpy.run_path(str(args.source/'scripts/package-app-runtime.py'))['require_universal'](
        app/'Contents/MacOS/ChimeraVM', exact=True)
    if receipt.get('AppConfiguration') != args.configuration:
        raise RuntimeError('Packaged app configuration does not match the requested build')
    identity = receipt['HostSigningIdentity'].upper()
    if receipt.get('DevelopmentAdHocSigned') or len(identity) != 40:
        raise RuntimeError('Release host executables must have a persistent signing identity')
    shared = args.source/'Private/DevelopmentSigning/Identity.plist'
    if shared.exists() and plistlib.loads(shared.read_bytes())['Identity'].upper() != identity:
        raise RuntimeError('Release does not use the shared private-repository identity')
    run('codesign', '--verify', '--deep', '--strict', app)
    allocator = runtime/'HostInstall/GraphicsTools/codesign_allocate'
    if set(run('lipo', '-archs', allocator).split()) != {'arm64', 'x86_64'}:
        raise RuntimeError('Host preparation requires a universal signing allocator')
    # This executable is called by system codesign, which requires Apple's
    # signature. It intentionally does not carry our shared signing identity.
    run('codesign', '--verify', '--strict', '-R', '=anchor apple', allocator)
    verify_linkage(allocator)
    hosts = [app/'Contents/MacOS/ChimeraVM', runtime/'bin/qemu-system-x86_64',
             app/'Contents/Helpers/Rosetta Installer.app/Contents/MacOS/VIMRosettaInstaller',
             runtime/'bin/qemu-img', runtime/'bin/apple-gfx-helper',
             runtime/'bin/libVIMPassthroughOpenGLHost.dylib',
             runtime/'HostInstall/install-worker', runtime/'HostInstall/cryptex-decoder',
             runtime/'HostInstall/offline-kext-notifications.dylib', runtime/'HostInstall/leopard-cache',
             runtime/'HostInstall/snow-leopard-cache', runtime/'HostInstall/lion-cache',
             runtime/'HostInstall/mountainlion-cache', runtime/'HostInstall/mavericks-cache',
             runtime/'HostInstall/yosemite-cache', runtime/'HostInstall/elcapitan-cache', runtime/'HostInstall/sierra-cache',
             runtime/'HostInstall/highsierra-cache', runtime/'HostInstall/mojave-cache', runtime/'HostInstall/catalina-cache',
             app/'Contents/Library/LaunchServices/com.mac.virtualintelmac.network-helper']
    if args.usb_helper != 'skip':
        hosts.append(app/'Contents/Library/LaunchServices'/USB_HELPER_LABEL)
    for path in hosts:
        architectures = set(run('lipo', '-archs', path).split())
        expected = {'x86_64'} if path.name in ('apple-gfx-helper','VIMRosettaInstaller') else {'arm64', 'x86_64'}
        if architectures != expected:
            raise RuntimeError(f'Wrong architectures: {path.name}: {architectures}')
        run('codesign', '--verify', '--strict', '-R', '=certificate leaf = H"'+identity+'"', path)
        verify_linkage(path)
        entitlements = subprocess.run(['codesign', '-d', '--entitlements', ':-', str(path)],
                                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout
        if b'cross-architecture-support' in entitlements or b'get-task-allow' in entitlements:
            raise RuntimeError(f'Development/restricted entitlement in shipped host executable: {path.name}')
    firmware = receipt.get('FirmwareCandidate')
    if not firmware or firmware.get('Configuration') != 'RELEASE' or not firmware.get('QuietBoot'):
        raise RuntimeError('Release requires the quiet RELEASE firmware')
    if receipt.get('RuntimeBootPolicy',{}).get('RuntimePolicyProtocol')!=1:
        raise RuntimeError('Release requires runtime-configurable EFI policy')
    for guest in ('mojave', 'catalina', 'bigsur'):
        directory=runtime/'Firmware'/guest
        if any(directory.glob('EFI*.img')):
            raise RuntimeError('Guest must load the single common EFI image directly: '+guest)
        if hashlib.sha256((runtime/'Firmware/Common/EFI.img').read_bytes()).hexdigest()!=receipt['EFIImages'][guest]:
            raise RuntimeError('EFI image checksum mismatch: '+guest)
        payload = receipt['GuestPayloads']['Guests'][guest]
        media = receipt['GuestSupportMedia'][guest]
        image = runtime/'GuestPayloads'/media['Image']
        if not image.is_file() or not image.stat().st_size:
            raise RuntimeError('Guest support media is missing: '+guest)
        entries = media['Files']
        name = 'payload.tar.xz' if payload['Archive'].endswith('.xz') else 'payload.tar.gz'
        if not entries.get(name,{}).get('Size'):
            raise RuntimeError('Embedded guest payload is missing: '+guest)
    if list((runtime/'GuestPayloads').glob('*.plist')):
        raise RuntimeError('Redundant outer guest support manifests in runtime')
    verify_unified_firmware(runtime, args.source, receipt)
    verify_opengl_runtime(runtime, args.source, receipt)
    tiger=runpy.run_path(str(args.source/'scripts/package-tiger-guest-support.py'))['verify'](runtime/'OpenGLGuests/tiger',args.source,packaged=True)
    if receipt.get('TigerGuestSupport')!=tiger:
        raise RuntimeError('Tiger native support packaging receipt mismatch')
    verify_usb_runtime(app, runtime, require_helper=(args.usb_helper != 'skip'), forbid_helper=(args.usb_helper == 'skip'))
    # A build must not accidentally copy the private key or local receipts into
    # the app. The helper policy contains only a public certificate fingerprint.
    for path in app.rglob('*'):
        if path.is_file() and path.suffix.lower() in ('.p12', '.pfx', '.keychain', '.keychain-db'):
            raise RuntimeError('Private credential file in app: '+path.name)
    print(f"Verified: universal app/QEMU/helpers/OpenGL executor, shared signing, portable linkage, one EFI with {len(receipt['UnifiedEFI']['Profiles'])} OS profiles, native Tiger support and period guest architectures/deployment targets.")


if __name__ == '__main__':
    main()
