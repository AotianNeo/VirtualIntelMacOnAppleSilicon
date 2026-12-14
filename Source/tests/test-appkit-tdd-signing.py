#!/usr/bin/env python3
"""Red -> Green TDD test for setup-development-signing.py PKCS12 OpenSSL 3+ import."""
import ast
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "Source/scripts/setup-development-signing.py"


def extract_pkcs12_flags() -> list[str]:
    """Extract the literal flags passed to `openssl pkcs12` in setup-development-signing.py."""
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "run":
            if node.args and isinstance(node.args[0], ast.List):
                elts = node.args[0].elts
                if (
                    len(elts) >= 2
                    and isinstance(elts[0], ast.Constant)
                    and elts[0].value == "openssl"
                    and isinstance(elts[1], ast.Constant)
                    and elts[1].value == "pkcs12"
                ):
                    flags = []
                    skip_next = False
                    for elt in elts[2:]:
                        if skip_next:
                            skip_next = False
                            continue
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                            if elt.value in ("-inkey", "-in", "-name", "-out", "-passout"):
                                skip_next = True
                                continue
                            flags.append(elt.value)
                    return flags
    raise AssertionError("Could not find `openssl pkcs12` invocation in setup-development-signing.py")


def test_pkcs12_import_with_openssl(openssl_bin: str, extra_flags: list[str]) -> None:
    version = subprocess.check_output([openssl_bin, "version"], text=True).strip()
    print(f"Testing {openssl_bin} ({version}) with flags: {extra_flags}")
    password = secrets.token_hex(16)
    kc_pass = secrets.token_hex(16)
    env = dict(os.environ, VIM_KEY_EXPORT_PASSWORD=password)
    with tempfile.TemporaryDirectory(prefix="vim-tdd-sign-") as tmp:
        d = Path(tmp)
        kc = d / "test.keychain-db"
        cfg = d / "cert.cnf"
        cfg.write_text(
            "[req]\nprompt = no\ndistinguished_name = subject\nx509_extensions = ext\n"
            "[subject]\nCN = VIM TDD Test\n"
            "[ext]\nbasicConstraints = critical,CA:FALSE\n"
            "keyUsage = critical,digitalSignature\n"
            "extendedKeyUsage = critical,codeSigning\n"
            "subjectKeyIdentifier = hash\n",
            encoding="utf-8",
        )
        key, cert, p12 = d / "key.pem", d / "cert.pem", d / "id.p12"
        subprocess.run(
            [openssl_bin, "req", "-new", "-x509", "-newkey", "rsa:2048",
             "-nodes", "-days", "1", "-config", str(cfg),
             "-keyout", str(key), "-out", str(cert)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        subprocess.run(["security", "create-keychain", "-p", kc_pass, str(kc)], check=True)
        try:
            subprocess.run(["security", "unlock-keychain", "-p", kc_pass, str(kc)], check=True)
            cmd = [
                openssl_bin, "pkcs12", *extra_flags,
                "-inkey", str(key), "-in", str(cert),
                "-name", "VIM TDD Test", "-out", str(p12),
                "-passout", "env:VIM_KEY_EXPORT_PASSWORD",
            ]
            res_exp = subprocess.run(cmd, env=env, capture_output=True, text=True)
            if res_exp.returncode != 0:
                raise AssertionError(f"openssl pkcs12 failed ({res_exp.returncode}): {res_exp.stderr.strip()}")
            res_imp = subprocess.run(
                ["security", "import", str(p12), "-k", str(kc),
                 "-P", password, "-T", "/usr/bin/codesign"],
                capture_output=True, text=True,
            )
            if res_imp.returncode != 0:
                raise AssertionError(
                    f"security import failed ({res_imp.returncode}): "
                    f"{(res_imp.stderr or res_imp.stdout).strip()}"
                )
        finally:
            subprocess.run(["security", "delete-keychain", str(kc)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main() -> int:
    flags = extract_pkcs12_flags()
    candidates = []
    default_openssl = shutil.which("openssl")
    if default_openssl:
        candidates.append(default_openssl)
    for extra in ("/opt/homebrew/Cellar/openssl@3/3.6.5/bin/openssl", "/usr/bin/openssl"):
        if os.path.isfile(extra) and extra not in candidates:
            candidates.append(extra)
    assert candidates, "No openssl binary found"
    for candidate in candidates:
        test_pkcs12_import_with_openssl(candidate, flags)
    print(f"PASS: PKCS12 export + macOS security import succeeded for {len(candidates)} OpenSSL/LibreSSL binaries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
