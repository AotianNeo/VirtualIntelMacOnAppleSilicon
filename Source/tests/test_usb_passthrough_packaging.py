"""USB passthrough build, signing, runtime packaging and CI regressions."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import os
from pathlib import Path
import plistlib
import re
import runpy
import shutil
import ssl
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
SOURCE = REPO_ROOT / "Source"
SCRIPTS = SOURCE / "scripts"
sys.path.insert(0, str(SCRIPTS))
import build_signing as signing
import build_usb_deps as usb


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


package = load_script("package-vag-runtime")
windows = load_script("build-windows-app")
helper = load_script("build-usb-helper")
host = load_script("build-host-runtime")
APP_ID = "com.hongyus.virtualaeroglass"
TEAM = "ABC1234567"
DEV_ID = f"Developer ID Application: Example, Inc. ({TEAM})"
FINGERPRINT = hashlib.sha1(b"leaf").hexdigest().upper()
OTHER = "B" * 40
MACHO = bytes.fromhex("cffaedfe")


def write(path, content=b"stub"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


def outputs(root):
    for rel in usb.REQUIRED_REL_PATHS:
        write(root / rel)


def archive_fixture(source):
    archive = source / "vendor/qemu-dependency-sources.tar.gz"
    archive.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "w:gz") as stream:
        for name, data in (("COPYING", b"LGPL-2.1"), ("configure", b"clean source")):
            member = tarfile.TarInfo(f"libusb/{name}")
            member.size = len(data)
            stream.addfile(member, io.BytesIO(data))
    write(source / "vendor/qemu-dependency-sources.sha256", hashlib.sha256(archive.read_bytes()).hexdigest().encode())
    write(source / "vendor/usbredir/COPYING.LIB", b"usbredir license")
    write(source / "vendor/qemu/COPYING", b"QEMU GPLv2 license")
    write(source.parent / "THIRD_PARTY_NOTICES.md", b"# Third-Party Notices\n")
    return archive


class TemporaryTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()


class USBDependencies(TemporaryTest):
    def test_refuse_unrelated_prefix_including_force(self):
        root = self.root / "HybridHypervisor"
        tracked = write(root / "Sources/Engine/Tracked.swift", b"tracked file")
        for force in (False, True):
            with self.subTest(force=force), self.assertRaisesRegex(RuntimeError, "unrelated directory"):
                usb.build_usb_deps(SOURCE, root, force_rebuild=force)
            self.assertEqual(tracked.read_bytes(), b"tracked file")
            self.assertEqual(list(root.iterdir()), [root / "Sources"])
        write(self.root / "unrelated/arm64/other-project.c")
        with self.assertRaisesRegex(RuntimeError, "unrelated directory"):
            usb.build_usb_deps(SOURCE, self.root / "unrelated")

    def test_never_delete_unmarked_or_symlinked_work_even_with_legacy_stamp(self):
        for case in ("unmarked", "symlink", "marker-symlink", "output-symlink"):
            with self.subTest(case=case):
                root = self.root / case
                work = root / usb.WORK_NAME
                write(root / usb.STAMP_NAME)
                target = self.root / (case + "-external")
                tracked = write(target / "keep")
                if case == "symlink":
                    write(target / usb.OWNER_NAME, usb.OWNER)
                    work.symlink_to(target)
                elif case == "marker-symlink":
                    work.mkdir()
                    (work / usb.OWNER_NAME).symlink_to(write(target / "marker", usb.OWNER))
                elif case == "output-symlink":
                    (root / "arm64").symlink_to(target)
                else:
                    tracked = write(work / "keep")
                with self.assertRaisesRegex(RuntimeError, "unowned|symlink"):
                    usb.build_usb_deps(SOURCE, root, force_rebuild=True)
                self.assertEqual(tracked.read_bytes(), b"stub")

    def test_changed_patch_and_force_recreate_only_owned_work(self):
        source = self.root / "source"
        archive_fixture(source)
        root = self.root / "USBDeps"
        work = root / usb.WORK_NAME
        tracked = write(root / "Sources/keep")
        write(root / usb.STAMP_NAME, b"legacy")
        patch = write(source / "vendor/patches/libusb-1.patch", b"patched")
        configure = work / "Sources/libusb/configure"

        def apply_patches(_, sources):
            self.assertEqual(sources, work / "Sources")
            self.assertEqual(configure.read_bytes(), b"clean source")
            self.assertFalse((work / "arm64.ini").exists())
            for name in ("arm64-libusb", "arm64-usbredir"):
                self.assertFalse((work / name).exists())
            if patch.exists():
                configure.write_bytes(patch.read_bytes())

        def build(cmd, **kwargs):
            if cmd[1] == "install" and cmd[0] == "meson":
                for rel in usb.REQUIRED_REL_PATHS:
                    if rel != usb.LIBUSB_LICENSE:
                        write(work / rel, b"prefix=/old\n" if rel.endswith(".pc") else b"fresh")

        with (mock.patch.object(usb, "usb_inputs_hash", side_effect=lambda _: patch.read_text() if patch.exists() else "removed"),
              mock.patch.object(usb, "apply_libusb_patches", side_effect=apply_patches) as patches,
              mock.patch.object(usb.shutil, "which", side_effect=lambda tool: tool),
              mock.patch.object(usb.subprocess, "check_output", return_value="/sdk"),
              mock.patch.object(usb.deployment_target, "undefine_unavailable", return_value=[]),
              mock.patch.object(usb, "_run", side_effect=build)):
            usb.build_usb_deps(source, root)
            self.assertEqual(configure.read_bytes(), b"patched")
            self.assertEqual((root / usb.LIBUSB_LICENSE).read_bytes(), b"LGPL-2.1")
            self.assertTrue((work / usb.OWNER_NAME).is_file())
            self.assertTrue((root / usb.OWNER_NAME).is_file())
            with mock.patch("sys.stdout", new_callable=io.StringIO):
                usb.build_usb_deps(source, root)
            self.assertEqual(patches.call_count, 1)
            for force in (False, True):
                for name in ("arm64-libusb", "arm64-usbredir"):
                    write(work / name / "stale.o")
                if not force:
                    patch.unlink()
                    self.assertFalse(usb.usb_deps_outputs_ready(root, source))
                usb.build_usb_deps(source, root, force_rebuild=force)
                self.assertEqual(configure.read_bytes(), b"clean source")
                self.assertTrue(usb.usb_deps_outputs_ready(root, source))
                self.assertTrue(tracked.exists())
            self.assertEqual(patches.call_count, 3)

    def test_stamp_and_required_outputs(self):
        root = self.root
        self.assertFalse(usb.usb_deps_outputs_ready(root))
        outputs(root)
        self.assertTrue(usb.usb_deps_outputs_ready(root))
        self.assertFalse(usb.usb_deps_outputs_ready(root, SOURCE))
        stamp = write(root / usb.STAMP_NAME, b"stale")
        self.assertFalse(usb.usb_deps_outputs_ready(root, SOURCE))
        stamp.write_bytes(b"\xff")
        self.assertFalse(usb.usb_deps_outputs_ready(root, SOURCE))
        fp = usb.compute_usb_deps_fingerprint(SOURCE)
        stamp.write_text(fp + "\n")
        # A matching input stamp without an authenticated output digest manifest must not pass.
        self.assertFalse(usb.usb_deps_outputs_ready(root, SOURCE))
        usb._write_output_manifest(root, fp)
        self.assertTrue(usb.usb_deps_outputs_ready(root, SOURCE))
        # Tampering with an archive while keeping the input stamp intact must invalidate readiness.
        archive = root / "arm64/lib/libusb-1.0.a"
        archive.write_bytes(b"tampered-archive")
        self.assertFalse(usb.usb_deps_outputs_ready(root, SOURCE))
        archive.write_bytes(b"stub")
        self.assertTrue(usb.usb_deps_outputs_ready(root, SOURCE))
        for rel in ("arm64/include/usbredirfilter.h", "arm64/share/licenses/libusb-LGPL-2.1.txt"):
            self.assertIn(rel, usb.REQUIRED_REL_PATHS)
            (root / rel).unlink()
            self.assertFalse(usb.usb_deps_outputs_ready(root, SOURCE))
            write(root / rel, b"")
            self.assertFalse(usb.usb_deps_outputs_ready(root, SOURCE))
            write(root / rel)


def identities(*entries):
    return "".join(f'  {i}) {fp} "{cn}"\n' for i, (fp, cn) in enumerate(entries, 1)) + f"  {len(entries)} valid identities found\n"


def developer_cert(fingerprint=FINGERPRINT, team=TEAM):
    return signing.CertificateInfo(fingerprint, DEV_ID, "Developer ID Certification Authority", team, signing.DEVELOPER_ID)


class SigningPolicy(TemporaryTest):
    def test_ad_hoc_and_helper_modes(self):
        with mock.patch.object(signing, "find_identity") as lookup:
            for value in ("-", ""):
                cert = signing.resolve_certificate(self.root, value)
                self.assertEqual(cert.fingerprint, "-")
                self.assertIn("--timestamp=none", signing.codesign_flags(cert))
                self.assertFalse(signing.should_embed_usb_helper(value, "auto"))
                with self.assertRaisesRegex(RuntimeError, "persistent"):
                    signing.should_embed_usb_helper(value, "require")
                with self.assertRaisesRegex(RuntimeError, "persistent"):
                    signing.build_smjobbless_requirements(APP_ID, helper.LABEL, cert)
            lookup.assert_not_called()
        for mode in ("require", "auto", "skip"):
            self.assertEqual(signing.should_embed_usb_helper(FINGERPRINT, mode), mode != "skip")

    def test_environment_and_explicit_local_resolve_receipt(self):
        name = signing.LOCAL_NAME
        write(self.root / "Build/DevelopmentSigning.plist", plistlib.dumps({"Identity": FINGERPRINT}))
        with (mock.patch.dict(os.environ, VIM_CODESIGN_IDENTITY="local"),
              mock.patch.object(subprocess, "run") as setup,
              mock.patch.object(subprocess, "check_output", return_value=identities((FINGERPRINT, name))),
              mock.patch.object(signing, "inspect_certificate", return_value=signing.CertificateInfo(FINGERPRINT, name, name))):
            self.assertEqual(signing.resolve_identity(self.root), FINGERPRINT)
            self.assertEqual(signing.resolve_identity(self.root, "local"), FINGERPRINT)
            self.assertEqual(setup.call_count, 2)
            setup.assert_called_with([sys.executable, str(self.root / "scripts/setup-development-signing.py")], check=True)

    def test_exact_cn_and_sha1_select_actual_certificate(self):
        # Model the command outputs, including two PEM blocks in a different order.
        pem = ssl.DER_cert_to_PEM_cert(b"leaf")
        listing = identities((FINGERPRINT, DEV_ID), (OTHER, DEV_ID + " 2"))
        escaped = DEV_ID.replace(",", r"\,")
        fields = (f"subject=UID=example,CN={escaped},OU={TEAM},O=Example\\, Inc.,C=US\n"
                  "issuer=CN=Developer ID Certification Authority,OU=G2,O=Apple Inc.,C=US\n")
        for value in (DEV_ID, FINGERPRINT.lower()):
            replies = [listing, ssl.DER_cert_to_PEM_cert(b"unrelated") + pem, fields]
            with mock.patch.object(subprocess, "check_output", side_effect=replies) as command:
                cert = signing.resolve_certificate(self.root, value)
                self.assertEqual(cert, developer_cert())
                self.assertEqual(command.call_args_list[0].args[0], ["security", "find-identity", "-v", "-p", "codesigning"])
                self.assertEqual(command.call_args_list[1].args[0], ["security", "find-certificate", "-a", "-Z", "-p"])
                self.assertEqual(command.call_args.kwargs["input"], pem)
        with mock.patch.object(subprocess, "check_output", return_value=listing):
            for value in ("Developer ID", "Example", FINGERPRINT[:12], "0" * 40, DEV_ID.lower()):
                with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "Cannot resolve"):
                    signing.resolve_identity(self.root, value)

    def test_ambiguous_cn_and_duplicate_local_setup_fail_before_creation(self):
        for name in (DEV_ID, signing.LOCAL_NAME):
            listing = identities((FINGERPRINT, name), (OTHER, name))
            with mock.patch.object(subprocess, "check_output", return_value=listing):
                with self.assertRaisesRegex(RuntimeError, "Ambiguous"):
                    signing.resolve_identity(self.root, name)
                self.assertEqual(signing.find_identity(OTHER), OTHER)
                if name == signing.LOCAL_NAME:
                    with (mock.patch.object(sys, "argv", ["setup-development-signing.py"]),
                          mock.patch.object(subprocess, "run") as run,
                          self.assertRaisesRegex(RuntimeError, "Ambiguous")):
                        runpy.run_path(str(SCRIPTS / "setup-development-signing.py"))
                    run.assert_not_called()

    def test_uninspectable_certificates_fail_closed(self):
        valid = identities((FINGERPRINT, DEV_ID))
        pem = ssl.DER_cert_to_PEM_cert(b"leaf")
        for results in ([OSError("no security")], [valid, ""], [valid, pem, OSError("no openssl")],
                        [valid, pem, "subject=CN=broken"],
                        [valid, pem, "subject=CN=Developer ID Application: Test\nissuer=CN=Developer ID Certification Authority,O=Apple Inc."],
                        [valid, pem, f"subject=CN=Developer ID Application: Test,OU={TEAM}\nissuer=CN=Fake CA"]):
            with (self.subTest(results=results), mock.patch.object(subprocess, "check_output", side_effect=results),
                  self.assertRaises(RuntimeError)):
                signing.resolve_certificate(self.root, FINGERPRINT)

    def test_apple_signing_flags_and_requirements(self):
        for kind in ("Apple Development", "Apple Distribution", "Developer ID Application"):
            cn = f"{kind}: Test ({TEAM})"
            ca = ("Developer ID Certification Authority" if kind == "Developer ID Application"
                  else "Apple Worldwide Developer Relations Certification Authority")
            fields = f"subject=CN={cn},OU={TEAM}\nissuer=CN={ca},O=Apple Inc."
            with (mock.patch.object(signing, "_certificate_pem", return_value="pem"),
                  mock.patch.object(subprocess, "check_output", return_value=fields)):
                cert = signing.inspect_certificate(FINGERPRINT)
            self.assertEqual(cert.apple_kind, kind)
            self.assertEqual(signing.codesign_flags(cert)[-3:], ["--options", "runtime", "--timestamp"])
            reqs = signing.build_smjobbless_requirements(APP_ID, helper.LABEL, cert)
            if kind == signing.DEVELOPER_ID:
                self.assertIn("field.1.2.840.113635.100.6.1.13", reqs[0])
                self.assertIn("field.1.2.840.113635.100.6.2.6", reqs[0])
            elif kind == signing.APPLE_DEVELOPMENT:
                expected = tuple(
                    f'anchor apple generic and identifier "{identifier}" and '
                    'certificate 1[field.1.2.840.113635.100.6.2.1] /* exists */ and '
                    'certificate leaf[field.1.2.840.113635.100.6.1.12] /* exists */ and '
                    f'certificate leaf[subject.OU] = "{TEAM}"'
                    for identifier in (APP_ID, helper.LABEL)
                )
                self.assertEqual(reqs, expected)
                if sys.platform == "darwin":
                    for req in expected:
                        compiled = subprocess.check_output(["csreq", "-r", "=" + req, "-t"], text=True)
                        self.assertIn("field.1.2.840.113635.100.6.1.12", compiled)
                        self.assertIn("field.1.2.840.113635.100.6.2.1", compiled)
                        self.assertIn(TEAM, compiled)
            else:
                self.assertIn(f'certificate leaf = H"{FINGERPRINT}"', reqs[0])

    def test_local_and_self_signed_lookalike_are_leaf_pinned(self):
        for cn in (signing.LOCAL_NAME, "Developer ID Application: Impostor"):
            fields = f"subject=CN={cn}\nissuer=CN={cn}"
            with (mock.patch.object(signing, "_certificate_pem", return_value="pem"),
                  mock.patch.object(subprocess, "check_output", return_value=fields)):
                cert = signing.inspect_certificate(FINGERPRINT)
            self.assertEqual(signing.codesign_flags(cert)[-1], "--timestamp=none")
            self.assertEqual(signing.build_smjobbless_requirements(APP_ID, helper.LABEL, cert),
                             tuple(f'identifier "{identifier}" and certificate leaf = H"{FINGERPRINT}"'
                                   for identifier in (APP_ID, helper.LABEL)))

    def test_tn3127_requirements_survive_leaf_renewal_but_bind_team_and_identifier(self):
        expected = tuple(
            f'anchor apple generic and identifier "{identifier}" and '
            'certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and '
            'certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and '
            f'certificate leaf[subject.OU] = "{TEAM}"'
            for identifier in (APP_ID, helper.LABEL)
        )
        for fp in (FINGERPRINT, OTHER):
            self.assertEqual(signing.build_smjobbless_requirements(APP_ID, helper.LABEL, developer_cert(fp)), expected)
        if sys.platform == "darwin":
            for req in expected:
                compiled = subprocess.check_output(["csreq", "-r", "=" + req, "-t"], text=True)
                self.assertIn("field.1.2.840.113635.100.6.1.13", compiled)
                self.assertIn("field.1.2.840.113635.100.6.2.6", compiled)
                self.assertIn(TEAM, compiled)
        with self.assertRaises(RuntimeError):
            signing.build_smjobbless_requirements('bad" or true', helper.LABEL, developer_cert())
        with self.assertRaises(RuntimeError):
            signing.build_smjobbless_requirements(APP_ID, helper.LABEL, developer_cert(team='bad"'))


class LinkageChecks(TemporaryTest):
    def setUp(self):
        super().setUp()
        self.app = self.root / "VM.app"
        runtime = self.app / "Contents/Resources/Runtime"
        self.qemu = write(runtime / "bin/qemu-system-x86_64", MACHO)
        self.lib = runtime / "lib"
        self.graph = {}
        self.ids = {}
        self.otool = mock.patch.object(subprocess, "check_output", side_effect=self.inspect)
        self.otool.start()
        self.addCleanup(self.otool.stop)

    def inspect(self, command, **kwargs):
        self.assertEqual(command[0], "otool")
        path = Path(command[-1])
        if command[1] == "-l":
            if path in self.ids:
                return f"cmd LC_ID_DYLIB\ncmdsize 64\nname {self.ids[path]} (offset 24)\n"
            if path == self.qemu:
                return "cmd LC_RPATH\ncmdsize 40\npath @executable_path/../lib (offset 12)\n"
            return ""
        return f"{path}:\n" + "".join(
            f"\t{dep} (compatibility version 1.0.0, current version 1.0.0)\n"
            for dep in self.graph.get(path, [])
        )

    def host_build(self):
        with mock.patch.object(host, "run"):
            host.build_qemu(self.root, self.qemu.parent, self.root, self.root, self.root, self.root)

    def test_direct_dynamic_usb_rejected_by_host_and_package(self):
        for dep in ("/opt/homebrew/opt/libusb/lib/libusb-1.0.0.dylib", "@rpath/libusbredirparser.1.dylib",
                    "@loader_path/libusbredirhost.dylib", "/usr/local/lib/libusb.dylib"):
            self.graph[self.qemu] = [dep]
            for verify in (self.host_build, lambda: package.verify_portability(self.app)):
                with self.subTest(dep=dep, verify=verify), self.assertRaisesRegex(RuntimeError, "static libusb"):
                    verify()

    def test_recursive_rpath_loader_path_cycle_and_dynamic_rejection(self):
        # Non-Mach-O fixture bytes keep the generic bundle scan out of this
        # test. The QEMU closure must inspect the reachable images itself.
        first = write(self.lib / "libA.dylib")
        second = write(self.lib / "libB.dylib")
        third = write(self.lib / "libC.dylib")
        self.graph = {
            self.qemu: ["@rpath/libA.dylib", "/usr/lib/libSystem.B.dylib"],
            first: ["@rpath/libA.dylib", "@loader_path/libB.dylib"],
            second: ["@rpath/libC.dylib"],
            third: ["@rpath/libA.dylib"],
        }
        package.verify_portability(self.app)
        for dep in ("@rpath/libusb-1.0.dylib", "@loader_path/libusbredirparser.dylib"):
            self.graph[third] = [dep]
            for verify in (self.host_build, lambda: package.verify_portability(self.app)):
                with self.subTest(dep=dep), self.assertRaisesRegex(RuntimeError, "static libusb.*libC"):
                    verify()
        self.graph[third] = ["@rpath/libMissing.dylib"]
        with self.assertRaisesRegex(RuntimeError, "Cannot resolve"):
            package.verify_portability(self.app)

    def test_distinct_images_with_same_basename_are_traversed(self):
        first = write(self.lib / "libX.dylib")
        second = write(self.lib / "other/libX.dylib")
        self.ids[first] = "@rpath/libX.dylib"
        self.graph = {
            self.qemu: [self.ids[first]],
            first: [self.ids[first], "@loader_path/other/libX.dylib"],
            second: ["@rpath/libusb-1.0.dylib"],
        }
        with self.assertRaisesRegex(RuntimeError, "static libusb.*other/libX"):
            package.verify_portability(self.app)

    def test_unrelated_bundled_macho_also_checked(self):
        binary = write(self.app / "Contents/Library/LaunchServices" / helper.LABEL, bytes.fromhex("cafebabf"))
        for dep in ("@rpath/libusbredirhost.1.dylib", "@loader_path/libusb-1.0.0.dylib"):
            self.graph[binary] = [dep]
            with self.assertRaisesRegex(RuntimeError, "static libusb"):
                package.verify_portability(self.app)

    def test_gpl_boundary_still_enforced(self):
        self.graph[self.qemu] = ["@rpath/libcrypto.3.dylib"]
        with self.assertRaisesRegex(RuntimeError, "GPLv2"):
            package.verify_portability(self.app)
        # Transitive GPLv2-incompatible dependencies in QEMU's dylib closure must also fail.
        glib = write(self.lib / "libglib-2.0.0.dylib")
        crypto = write(self.lib / "libcrypto.3.dylib")
        self.graph = {
            self.qemu: ["@rpath/libglib-2.0.0.dylib"],
            glib: ["@rpath/libcrypto.3.dylib"],
            crypto: [],
        }
        with self.assertRaisesRegex(RuntimeError, "GPLv2"):
            package.verify_portability(self.app)


class Packaging(TemporaryTest):
    def setUp(self):
        super().setUp()
        self.source = self.root / "Source"
        self.build = self.source / "Build"
        self.deps = self.build / "USBDeps-arm64"
        self.qemu = self.build / "QEMU-arm64"
        self.app = self.root / "VM.app"
        self.licenses = self.app / "Contents/Resources/Licenses"
        self.archive = archive_fixture(self.source)
        for name in ("qemu-system-x86_64", "qemu-img"):
            write(self.qemu / name)

    def run_packager(self, cert, embed, *, usb_helper_mode="auto", seed_stale_helper=False):
        gpu = self.build / "GPU-arm64"
        for name in ("libexec/virgl_render_server", "libexec/swtpm", "lib/libvirglrenderer.1.dylib",
                     "lib/libdxmt-native.dylib", "lib/libd3dmetal-native.dylib", "lib/libepoxy.0.dylib",
                     "ANGLE.xcarchive/Products/usr/local/lib/libEGL.dylib",
                     "ANGLE.xcarchive/Products/usr/local/lib/libGLESv2.dylib"):
            write(gpu / name)
        input_app = self.root / "input.app"
        input_app.mkdir(parents=True, exist_ok=True)
        info = {"CFBundleIdentifier": APP_ID}
        if seed_stale_helper:
            write(input_app / "Contents/Library/LaunchServices" / helper.LABEL, b"stale-helper")
            info["SMPrivilegedExecutables"] = {helper.LABEL: "stale-req"}
            info["VIMUSBHelperSourceHash"] = "stale-hash"
        write(input_app / "Contents/Info.plist", plistlib.dumps(info))
        args = ["package-vag-runtime.py", "--app", str(input_app), "--output", str(self.app),
                "--without-guest-tools", "--signing-identity", cert.fingerprint,
                "--usb-helper", usb_helper_mode]
        calls = mock.Mock()

        def fake_subprocess(cmd, **kwargs):
            if cmd and cmd[0] == "/usr/bin/ditto":
                shutil.copytree(cmd[1], cmd[2], symlinks=True)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with (mock.patch("sys.stdout", new_callable=io.StringIO),
              mock.patch.object(sys, "argv", args),
              mock.patch.object(package, "__file__", str(self.source / "scripts" / args[0])),
              mock.patch.object(package, "copy_pc_bios"),
              mock.patch.object(package, "relocate_macho"),
              mock.patch.object(package, "verify_portability"),
              mock.patch.object(subprocess, "run", side_effect=fake_subprocess) as run,
              mock.patch.object(signing, "resolve_certificate", return_value=cert),
              mock.patch.object(usb, "compute_usb_deps_fingerprint", return_value="current"),
              mock.patch.object(usb, "usb_deps_outputs_ready", wraps=usb.usb_deps_outputs_ready) as ready,
              mock.patch.object(usb, "build_usb_deps", calls.rebuild),
              mock.patch.object(runpy, "run_path", return_value={"build": calls.helper})):
            self.assertEqual(package.main(), 0)
            if embed:
                ready.assert_called_once_with(self.deps, self.source)
                calls.rebuild.assert_called_once_with(self.source, self.deps)
                self.assertEqual([call[0] for call in calls.mock_calls], ["rebuild", "helper"])
                self.assertEqual(calls.helper.call_args.kwargs["dependencies"], self.deps)
            else:
                calls.rebuild.assert_not_called()
                calls.helper.assert_not_called()
            self.assertIn(mock.call(signing.codesign_flags(cert) + [str(self.app)], check=True), run.call_args_list)

    def assert_licenses(self, libusb):
        self.assertEqual((self.licenses / "libusb-LGPL-2.1.txt").read_bytes(), libusb)
        self.assertEqual((self.licenses / "usbredir-LGPL-2.1.txt").read_bytes(), b"usbredir license")
        self.assertEqual((self.licenses / "QEMU-GPL-2.0.txt").read_bytes(), b"QEMU GPLv2 license")
        self.assertEqual((self.licenses / "THIRD_PARTY_NOTICES.md").read_bytes(), b"# Third-Party Notices\n")

    def test_stale_complete_prefix_rebuilt_before_signing_helper(self):
        outputs(self.deps)
        write(self.deps / usb.STAMP_NAME, b"stale")
        self.run_packager(developer_cert(), embed=True)
        self.assert_licenses(b"stub")

    def test_ad_hoc_package_with_no_prefix_uses_verified_archive(self):
        self.run_packager(signing.CertificateInfo("-"), embed=False)
        self.assert_licenses(b"LGPL-2.1")
        self.archive.write_bytes(b"wrong archive")
        with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
            usb.stage_usb_licenses(self.source, self.app, self.deps)

    def test_skip_and_ad_hoc_strip_inherited_usb_helper(self):
        for cert, mode in ((developer_cert(), "skip"), (signing.CertificateInfo("-"), "auto")):
            with self.subTest(mode=mode, signer=cert.fingerprint):
                self.run_packager(cert, embed=False, usb_helper_mode=mode, seed_stale_helper=True)
                self.assertFalse((self.app / "Contents/Library/LaunchServices" / helper.LABEL).exists())
                out_info = plistlib.loads((self.app / "Contents/Info.plist").read_bytes())
                self.assertNotIn("SMPrivilegedExecutables", out_info)
                self.assertNotIn("VIMUSBHelperSourceHash", out_info)

    def test_windows_incremental_relink_signing_and_licenses(self):
        write(self.build / "HybridEngine/Package/.build/release/libEngine.a")
        built_app = self.build / "App/Build/Products/Debug/Virtual Aero Glass.app"
        write(built_app / "Contents/Info.plist", plistlib.dumps({"CFBundleIdentifier": APP_ID}))
        write(self.deps / usb.LIBUSB_LICENSE, b"installed license")
        # Reproduce Meson's real unnormalized pkgconfig-relative static archive paths.
        libs = [f"{self.deps}/arm64/lib/pkgconfig/../../lib/{name}" for name in ("libusbredirparser.a", "libusb-1.0.a")]
        write(self.qemu / "build.ninja", ("hw/usb/redirect.c " + " ".join(libs)).encode())
        for cert in (signing.CertificateInfo("-"), developer_cert()):
            args = ["build-windows-app.py", "--signing-identity", cert.fingerprint, "--output", str(self.app), "--jobs", "2"]
            fake_pkg = mock.Mock()
            fake_pkg.strip_inherited_usb_helper = package.strip_inherited_usb_helper
            with (self.subTest(signer=cert.apple_kind), mock.patch("sys.stdout", new_callable=io.StringIO),
                  mock.patch.object(sys, "argv", args),
                  mock.patch.object(windows, "__file__", str(self.source / "scripts" / args[0])),
                  mock.patch.object(windows, "_load_packager", return_value=fake_pkg),
                  mock.patch.object(windows, "run") as run,
                  mock.patch.object(usb, "verify_qemu_linkage"),
                  mock.patch.object(usb, "usb_deps_outputs_ready", return_value=True),
                  mock.patch.object(usb, "build_usb_deps", return_value=self.deps),
                  mock.patch.object(signing, "resolve_certificate", return_value=cert),
                  mock.patch.object(runpy, "run_path", return_value={"build": mock.Mock()}) as build):
                windows.main()
                run.assert_any_call(["ninja", "-j2", "qemu-system-x86_64", "qemu-img"], cwd=self.qemu)
                self.assertFalse(any(call.args[0][0].endswith("/configure") for call in run.call_args_list))
                run.assert_any_call(signing.codesign_flags(cert) + [str(self.app)])
                self.assertEqual(build.called, bool(cert.apple_kind))
                self.assertEqual(fake_pkg.relocate_macho.call_count, 2)
                fake_pkg.bundle_sdl3_if_needed.assert_called_once()
                fake_pkg.verify_portability.assert_called()
                fake_pkg.smoke_check_runtime.assert_called_once_with(self.app)
                self.assert_licenses(b"installed license")

    def test_helper_embeds_reciprocal_trust_and_hashes_client_requirement(self):
        app_plist = write(self.app / "Contents/Info.plist", plistlib.dumps({"CFBundleIdentifier": APP_ID}))
        write(self.deps / usb.LIBUSB_LICENSE, b"installed license")
        for name in ("libusb-1.0.a", "libusbredirhost.a", "libusbredirparser.a"):
            write(self.deps / "arm64/lib" / name, b"!<arch>\n")
        hashes = []
        for cert in (developer_cert(), developer_cert(OTHER), developer_cert(team="TEAM123456")):
            client, service = signing.build_smjobbless_requirements(APP_ID, helper.LABEL, cert)

            def compile_helper(cmd, **kwargs):
                if cmd[:2] == ["xcrun", "clang"]:
                    output = Path(cmd[-1])
                    metadata = plistlib.loads((output.parent / "Info.plist").read_bytes())
                    self.assertEqual(metadata["SMAuthorizedClients"], [client])
                    self.assertIn("VIM_USB_CLIENT_REQUIREMENT", (output.parent / "VIMUSBTrust.h").read_text())
                    output.write_bytes(MACHO)

            with (mock.patch.dict(os.environ, SOURCE_DATE_EPOCH="123"),
                  mock.patch.object(signing, "resolve_certificate", return_value=cert),
                  mock.patch.object(subprocess, "run", side_effect=compile_helper) as run):
                result = helper.build(SOURCE, self.app, cert.fingerprint, self.deps,
                                      archs=("arm64",), check_freshness=False)
                destination = self.app / "Contents/Library/LaunchServices" / helper.LABEL
                run.assert_any_call(signing.codesign_flags(cert) + ["--identifier", helper.LABEL, str(destination)], check=True)
            self.assertEqual(result["SigningRequirement"], service)
            self.assertEqual(plistlib.loads(app_plist.read_bytes())["SMPrivilegedExecutables"][helper.LABEL], service)
            self.assertEqual((self.licenses / "libusb-LGPL-2.1.txt").read_bytes(), b"installed license")
            self.assertEqual((self.licenses / "usbredir-LGPL-2.1.txt").read_bytes(),
                             (SOURCE / "vendor/usbredir/COPYING.LIB").read_bytes())
            hashes.append(result["SourceHash"])
        self.assertEqual(hashes[0], hashes[1])
        self.assertNotEqual(hashes[1], hashes[2])


class BuildIntegration(unittest.TestCase):
    def test_usb_helper_service_identifier_is_consistent(self):
        proto = (SOURCE / "USBHelper/VIMUSBProtocol.h").read_text()
        label = re.search(r'#define\s+VIM_USB_SERVICE\s+@"([^"]+)"', proto)
        self.assertIsNotNone(label)
        self.assertEqual(label.group(1), APP_ID + ".usb-helper")
        self.assertEqual(helper.LABEL, label.group(1))
        verifier = load_script("verify-release-build")
        self.assertEqual(verifier.USB_HELPER_LABEL, label.group(1))
        workflow = (REPO_ROOT / ".github/workflows/build-release.yml").read_text()
        self.assertIn("verify-release-build.py", workflow)
        self.assertIn("target_commitish: ${{ github.sha }}", workflow)
        self.assertIn('if ! LS_REMOTE_OUT=$(git ls-remote', workflow)
        self.assertIn('PEELED_SHA=', workflow)
        self.assertIn('EXISTING_SHA="${PEELED_SHA:-$LIGHTWEIGHT_SHA}"', workflow)

    def test_ci_cache_keys_include_independent_usb_key(self):
        keys = load_script("ci-cache-keys").compute_cache_keys(REPO_ROOT, "xcode-27")
        self.assertEqual(keys["usb_key"], "xcode-27-usb-v1-" + usb.compute_usb_deps_fingerprint(SOURCE))
        self.assertEqual(len({keys["usb_key"], keys["gpu_key"], keys["vtpm_key"]}), 3)

    def test_cache_warmer_triggers_and_license_staging(self):
        workflow = (REPO_ROOT / ".github/workflows/warm-ci-caches.yml").read_text()
        block = workflow.split("  push:\n", 1)[1].split("\n  workflow_dispatch:", 1)[0]
        self.assertIn("paths:", block)
        for script in ("deployment_target.py", "build-universal-dependencies.py", "build_usb_deps.py", "usb_dependency_state.py"):
            self.assertIn(f"Source/scripts/{script}", block)
        self.assertIn("Source/Build/USBDeps-arm64/arm64\n", workflow)
        self.assertIn(f"test -s Source/Build/USBDeps-arm64/{usb.LIBUSB_LICENSE}", workflow)

    def test_packaging_and_runtime_suites_registered_together(self):
        suites = load_script("run-host-unit-tests").DEFAULT_SUITES
        i = suites.index("Source/tests/test_usb_passthrough_packaging.py")
        self.assertEqual(suites[i + 1], "Source/tests/test_usb_passthrough_runtime.py")

    def test_host_runtime_builder_enables_usb_redir(self):
        text = (SCRIPTS / "build-host-runtime.py").read_text()
        self.assertIn("'--enable-usb-redir'", text)
        self.assertIn("'usb'", text)
        self.assertIn("usb-redir,help", text)

    def test_release_verifier_enforces_usb_notices_and_helper_policy(self):
        verifier = load_script("verify-release-build")
        with tempfile.TemporaryDirectory() as td:
            app = Path(td) / "Virtual Aero Glass.app"
            runtime = app / "Contents/Resources/Runtime"
            qemu = write(runtime / "bin/qemu-system-x86_64", MACHO)
            write(app / "Contents/Info.plist", plistlib.dumps({"CFBundleIdentifier": APP_ID}))
            for name in verifier.REQUIRED_USB_LICENSES:
                write(app / "Contents/Resources/Licenses" / name, b"notice")
            ok_help = subprocess.CompletedProcess([str(qemu)], 0, "usb-redir options:\n  chardev=<str>\n", "")
            with (mock.patch.object(verifier.build_usb_deps, "verify_qemu_linkage"),
                  mock.patch.object(verifier.subprocess, "run", return_value=ok_help)):
                verifier.verify_usb_runtime(app, runtime, require_helper=False, forbid_helper=True)
                with self.assertRaisesRegex(RuntimeError, "Required privileged USB helper missing"):
                    verifier.verify_usb_runtime(app, runtime, require_helper=True)
                (app / "Contents/Resources/Licenses/QEMU-GPL-2.0.txt").unlink()
                with self.assertRaisesRegex(RuntimeError, "Missing required license/notice"):
                    verifier.verify_usb_runtime(app, runtime, require_helper=False)


if __name__ == "__main__":
    unittest.main()
