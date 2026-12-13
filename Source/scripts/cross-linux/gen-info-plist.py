#!/usr/bin/env python3
"""Generate Contents/Info.plist natively on Linux from Source/support/App-Info.plist
and Source/VirtualIntelMac.xcodeproj/project.pbxproj (zero prebuilt Info.plist needed)."""
import argparse
from datetime import datetime, timezone
from pathlib import Path
import plistlib
import re
import subprocess


def parse_pbxproj_settings(pbx_path: Path) -> dict:
    txt = pbx_path.read_text(encoding="utf-8")
    out = {}
    for key in (
        "MARKETING_VERSION",
        "CURRENT_PROJECT_VERSION",
        "PRODUCT_BUNDLE_IDENTIFIER",
        "MACOSX_DEPLOYMENT_TARGET",
    ):
        m = re.search(rf"\b{key}\s*=\s*\"?([^;\"]+)\"?;", txt)
        if m:
            out[key] = m.group(1).strip()
    return out


def resolve_git_version(repo: Path):
    try:
        sha = subprocess.check_output(
            ["git", "-c", "safe.directory=*", "-C", str(repo), "rev-parse", "--short=8", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        ts = subprocess.check_output(
            ["git", "-c", "safe.directory=*", "-C", str(repo), "show", "-s", "--format=%ct", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        build = datetime.fromtimestamp(int(ts), timezone.utc).strftime("%Y%m%d.%H%M")
        if sha:
            return sha, build
    except Exception:
        pass
    return None, None


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--app-info", type=Path, required=True)
    ap.add_argument("--pbxproj", type=Path, required=True)
    ap.add_argument("--repo", type=Path, default=None)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--min-macos", default="13.0")
    args = ap.parse_args()

    info = plistlib.loads(args.app_info.read_bytes())
    cfg = parse_pbxproj_settings(args.pbxproj)
    repo = args.repo.resolve() if args.repo else args.pbxproj.resolve().parents[2]
    git_sha, git_build = resolve_git_version(repo)

    defaults = {
        "CFBundleDevelopmentRegion": "en",
        "CFBundleExecutable": "ChimeraVM",
        "CFBundleIconFile": "AppIcon",
        "CFBundleIconName": "AppIcon",
        "CFBundleIdentifier": cfg.get("PRODUCT_BUNDLE_IDENTIFIER", "com.aotianneo.chimeravm"),
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": "ChimeraVM",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": git_sha or cfg.get("MARKETING_VERSION", "git"),
        "CFBundleVersion": git_build or cfg.get("CURRENT_PROJECT_VERSION", "1"),
        "LSMinimumSystemVersion": args.min_macos,
        "NSMainNibFile": "MainMenu",
        "NSPrincipalClass": "NSApplication",
        "NSHighResolutionCapable": True,
        "NSSupportsAutomaticGraphicsSwitching": True,
    }
    for k, v in defaults.items():
        info.setdefault(k, v)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(plistlib.dumps(info, fmt=plistlib.FMT_XML, sort_keys=True))
    print(f"Generated {args.out} (version={info['CFBundleShortVersionString']} build={info['CFBundleVersion']})", flush=True)


if __name__ == "__main__":
    main()
