#!/usr/bin/env python3
"""Fetch ONLY the ~58 MiB official Apple CLTools_macOSNMOS_SDK.pkg directly from
Apple's public swscan.apple.com / swcdn.apple.com Software Update CDN.
Zero Apple ID login, zero secrets, zero 680 MiB CLTools_Executables.pkg needed.
"""
import argparse
import lzma
import os
from pathlib import Path
import plistlib
import shutil
import struct
import subprocess
import sys
import urllib.request
import xml.etree.ElementTree as ET
import zlib

CATALOG_URL = (
    "https://swscan.apple.com/content/catalogs/others/"
    "index-26-15-14-13-12-10.16-10.15-10.14-10.13-10.12-10.11-10.10-10.9-"
    "mountainlion-lion-snowleopard-leopard.merged-1.sucatalog"
)
UA = {"User-Agent": "Software%20Update (unknown version) CFNetwork/1400"}


def http_open(url):
    return urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60)


def find_latest_sdk_pkg():
    print("Querying Apple public Software Update catalog...", flush=True)
    with http_open(CATALOG_URL) as resp:
        cat = plistlib.loads(resp.read())

    cands = []
    for pid, prod in cat.get("Products", {}).items():
        pkgs = {
            Path(p["URL"]).name: (p["URL"], p.get("Size", 0))
            for p in prod.get("Packages", [])
            if "URL" in p
        }
        if "CLTools_macOSNMOS_SDK.pkg" in pkgs:
            cands.append((str(prod.get("PostDate", "")), pid, pkgs["CLTools_macOSNMOS_SDK.pkg"]))
    if not cands:
        raise RuntimeError("No CLTools_macOSNMOS_SDK.pkg found in Apple sucatalog")
    cands.sort()
    return cands[-1]


def extract_xar_pbzx_pkg(pkg_path: Path, out_dir: Path):
    with open(pkg_path, "rb") as f:
        magic, hdr_size, _ver, toc_comp, _toc_uncomp, _cksum = struct.unpack(">4sHHQQI", f.read(28))
        if magic != b"xar!":
            raise RuntimeError(f"Invalid xar magic in {pkg_path}: {magic!r}")
        f.seek(hdr_size)
        toc = ET.fromstring(zlib.decompress(f.read(toc_comp)))
        heap = hdr_size + toc_comp
        pnode = next(
            (n for n in toc.iter("file") if (el := n.find("name")) is not None and el.text == "Payload"),
            None,
        )
        if pnode is None:
            raise RuntimeError(f"Missing Payload entry in {pkg_path}")
        off = int(pnode.find("data/offset").text)
        length = int(pnode.find("data/length").text)
        f.seek(heap + off)
        magic4 = f.read(4)
        f.seek(heap + off)

        out_dir.mkdir(parents=True, exist_ok=True)
        proc = subprocess.Popen(["cpio", "-idmu", "--quiet"], cwd=out_dir, stdin=subprocess.PIPE)
        try:
            if magic4 == b"pbzx":
                f.read(4)
                _flags = struct.unpack(">Q", f.read(8))[0]
                end_pos = heap + off + length
                while f.tell() < end_pos:
                    ch = f.read(16)
                    if len(ch) < 16:
                        break
                    usz, csz = struct.unpack(">QQ", ch)
                    chunk = f.read(csz)
                    proc.stdin.write(chunk if csz == usz else lzma.decompress(chunk))
            elif magic4[:2] == b"\x1f\x8b":
                dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
                rem = length
                while rem > 0:
                    blk = f.read(min(rem, 1024 * 1024))
                    if not blk:
                        break
                    rem -= len(blk)
                    proc.stdin.write(dec.decompress(blk))
                proc.stdin.write(dec.flush())
            else:
                raise RuntimeError(f"Unsupported Payload format: {magic4!r}")
        finally:
            proc.stdin.close()
            rc = proc.wait()
            if rc != 0:
                raise RuntimeError(f"cpio exited with status {rc}")


def resolve_sdk_dir(out_dir: Path) -> Path:
    sdks_root = out_dir / "Library/Developer/CommandLineTools/SDKs"
    if not sdks_root.is_dir():
        raise RuntimeError(f"SDKs directory not found under {out_dir}")
    # Prefer concrete versioned MacOSX*.sdk directory (not broken symlink)
    concrete = sorted(
        p for p in sdks_root.glob("MacOSX*.sdk")
        if p.is_dir() and not p.is_symlink() and (p / "SDKSettings.json").is_file()
    )
    if not concrete:
        raise RuntimeError(f"No concrete MacOSX*.sdk found under {sdks_root}")
    return concrete[-1]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--cache", type=Path, required=True)
    ap.add_argument("--write-path-file", type=Path, default=None)
    args = ap.parse_args()

    out_dir = args.out.resolve()
    cache_dir = args.cache.resolve()
    cache_dir.mkdir(parents=True, exist_ok=True)

    # Fast path: reuse already-extracted SDK in --out if valid
    sdks_root = out_dir / "Library/Developer/CommandLineTools/SDKs"
    if sdks_root.is_dir():
        try:
            sdk_path = resolve_sdk_dir(out_dir)
            print(f"Reusing extracted Apple SDK: {sdk_path}", flush=True)
            if args.write_path_file:
                args.write_path_file.write_text(str(sdk_path) + "\n")
            return
        except RuntimeError:
            pass

    # Reuse any cached CLTools_macOSNMOS_SDK.pkg in --cache if already downloaded (avoids repeat CDN traffic)
    cached_pkgs = sorted(cache_dir.glob("*-CLTools_macOSNMOS_SDK.pkg"))
    if cached_pkgs and cached_pkgs[-1].stat().st_size > 20 * 1024 * 1024:
        pkg_path = cached_pkgs[-1]
        print(f"Reusing cached Apple CDN pkg: {pkg_path.name} ({pkg_path.stat().st_size / (1024*1024):.2f} MiB)", flush=True)
    else:
        dt, pid, (pkg_url, sz) = find_latest_sdk_pkg()
        pkg_path = cache_dir / f"{pid}-CLTools_macOSNMOS_SDK.pkg"
        print(f"Downloading {pkg_path.name} ({dt}, {sz / (1024*1024):.2f} MiB) from swcdn.apple.com...", flush=True)
        tmp = pkg_path.with_suffix(".tmp")
        with http_open(pkg_url) as resp, open(tmp, "wb") as fh:
            shutil.copyfileobj(resp, fh)
        tmp.rename(pkg_path)
        print(f"Downloaded {pkg_path.name} ({pkg_path.stat().st_size / (1024*1024):.2f} MiB)", flush=True)

    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    extract_xar_pbzx_pkg(pkg_path, out_dir)
    sdk_path = resolve_sdk_dir(out_dir)
    print(f"Apple official SDK ready: {sdk_path}", flush=True)
    if args.write_path_file:
        args.write_path_file.write_text(str(sdk_path) + "\n")


if __name__ == "__main__":
    main()
