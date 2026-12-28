"""ChimeraVM release contracts that do not require Xcode, Keychain or a built runtime."""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
import build_signing


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / (name + ".py"))
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    return script


windows = load_script("build-windows-app")
verifier = load_script("verify-release-build")


class ChimeraReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.app = self.root / "ChimeraVM.app"
        self.contents = self.app / "Contents"
        self.runtime = self.contents / "Resources/Runtime"
        self.runtime.mkdir(parents=True)
        self.info = self.contents / "Info.plist"

    def test_universal_builders_keep_persistent_identity(self):
        with mock.patch.dict(os.environ, VIM_CODESIGN_IDENTITY="-"):
            with self.assertRaisesRegex(RuntimeError, "persistent"):
                build_signing.resolve_identity(self.root)
            self.assertEqual(build_signing.resolve_certificate(self.root).fingerprint, "-")
        cert = build_signing.CertificateInfo("A" * 40)
        with (mock.patch.dict(os.environ, VIM_CODESIGN_IDENTITY=""),
              mock.patch.object(build_signing, "resolve_certificate", return_value=cert) as resolve):
            self.assertEqual(build_signing.resolve_identity(self.root, ""), cert.fingerprint)
            resolve.assert_called_once_with(self.root, "local")

    def test_removing_inherited_usb_policy_preserves_network_helper(self):
        services = self.contents / "Library/LaunchServices"
        services.mkdir(parents=True)
        network = "com.mac.virtualintelmac.network-helper"
        labels = (verifier.USB_HELPER_LABEL, verifier.LEGACY_USB_HELPER_LABEL)
        for label in (*labels, network):
            (services / label).write_bytes(b"binary")
        self.info.write_bytes(plistlib.dumps({
            "SMPrivilegedExecutables": {label: label for label in (*labels, network)},
            "VIMUSBHelperSourceHash": "stale",
            "VIMNetworkHelperSourceHash": "keep",
        }, fmt=plistlib.FMT_BINARY))
        receipt = self.runtime / "Packaging.plist"
        receipt.write_bytes(plistlib.dumps({"NetworkHelper": "keep", "USBHelper": "stale"}))
        windows._strip_inherited_usb_helper(self.app)
        self.assertEqual(list(services.iterdir()), [services / network])
        self.assertTrue(self.info.read_bytes().startswith(b"bplist"))
        self.assertEqual(plistlib.loads(self.info.read_bytes()), {
            "SMPrivilegedExecutables": {network: network},
            "VIMNetworkHelperSourceHash": "keep",
        })
        self.assertEqual(plistlib.loads(receipt.read_bytes()), {"NetworkHelper": "keep"})

    def test_runtime_smoke_requires_working_usb_redirection(self):
        qemu = self.runtime / "bin/qemu-system-x86_64"
        usb = mock.Mock()
        with (mock.patch.dict(sys.modules, build_usb_deps=usb),
              mock.patch.object(windows, "run") as run,
              mock.patch.object(subprocess, "run") as probe):
            probe.return_value = subprocess.CompletedProcess([], 0, "", "chardev=<str>")
            windows._smoke_check_runtime(self.app)
            usb.verify_qemu_linkage.assert_called_once_with(qemu, bundle=self.app)
            self.assertEqual([call.args[0] for call in run.call_args_list],
                             [[str(binary), "--version"] for binary in (qemu, qemu.with_name("qemu-img"))])
            self.assertEqual(probe.call_args.args[0], [str(qemu), "-device", "usb-redir,help"])
            self.assertEqual(set(probe.call_args.kwargs["env"]), {"PATH", "HOME"})
            probe.return_value = subprocess.CompletedProcess([], 0, "", "device not found")
            with self.assertRaisesRegex(RuntimeError, "usb-redir"):
                windows._smoke_check_runtime(self.app)

    @unittest.skipUnless(shutil.which("openssl"), "requires OpenSSL")
    def test_update_manifest_signed_for_chimeravm(self):
        self.info.write_bytes(plistlib.dumps({
            "VIMReleaseVersion": "2.0-rc.1", "CFBundleVersion": "124",
            "CFBundleShortVersionString": "2.0", "LSMinimumSystemVersion": "15.0",
        }))
        (self.runtime / "GuestToolsVersion.json").write_text('{"agent_version":"1.2"}')
        asset = self.root / "ChimeraVM-arm64.zip"
        asset.write_bytes(b"zip" * 400000)
        iso = self.root / "VirtualAeroGlassTools.iso"
        iso.write_bytes(b"guest tools")
        manifest = self.root / "release-manifest.json"
        private = self.root / "test.pem"
        public = self.root / "test.pub"
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout",
                        "-out", private], check=True)
        subprocess.run(["openssl", "pkey", "-in", private, "-pubout", "-out", public], check=True)
        subprocess.run([sys.executable, SCRIPTS / "write-release-manifest.py", "--app", self.app,
                        "--zip", asset, "--tools-iso", iso, "--output", manifest,
                        "--ecdsa-key", private], check=True, capture_output=True)
        metadata = json.loads(manifest.read_text())
        self.assertEqual(metadata["repository"], "AotianNeo/VirtualIntelMacOnAppleSilicon")
        self.assertEqual(metadata["tag"], "v2.0-rc.1")
        self.assertTrue(metadata["prerelease"])
        self.assertEqual(metadata["guest_tools"], {
            "agent_version": "1.2", "iso_name": iso.name, "iso_size": iso.stat().st_size,
            "iso_sha256": hashlib.sha256(iso.read_bytes()).hexdigest(),
        })
        digest = hashlib.sha256(asset.read_bytes()).hexdigest()
        signature = self.root / "test.sig"
        signature.write_bytes(base64.b64decode(metadata["asset"].pop("sig_ecdsa_p256"), validate=True))
        self.assertEqual(metadata["asset"], {"name": asset.name, "size": asset.stat().st_size, "sha256": digest})
        payload = f"ChimeraVM-Update-v1\n2.0-rc.1\n{digest}\n{asset.stat().st_size}".encode()
        subprocess.run(["openssl", "dgst", "-sha256", "-verify", public, "-signature", signature],
                       input=payload, check=True, capture_output=True)


if __name__ == "__main__":
    unittest.main()
