#!/usr/bin/env python3
"""Fetch official Homebrew arm64 bottles from ghcr.io into a Linux cross-compile sysroot
and relocate @@HOMEBREW_*@@ placeholders in .pc files and Mach-O dylibs via llvm-install-name-tool."""
import argparse
import concurrent.futures
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import urllib.request

ROOT_FORMULAS = [
    "glib",
    "json-glib",
    "pixman",
    "libslirp",
    "gnutls",
    "jpeg-turbo",
    "libpng",
    "zstd",
    "libssh",
    "libusb",
    "gettext",
    "molten-vk",
    "vulkan-loader",
    "vulkan-headers",
    "sdl2-compat",
]

# Isolated formulas are extracted into Cellar/ and opt/<name> with relocated
# dylibs and .pc files, but NEVER symlinked into the top-level sysroot/{lib,include}
# so GPLv2-only QEMU cannot accidentally see OpenSSL or LLVM@15 headers/libs.
ISOLATED_FORMULAS = [
    "openssl@3",
    "llvm@15",
]

SKIP_DEPS = {
    "python@3.12", "python@3.13", "python@3.14", "perl", "ruby",
    "cmake", "meson", "ninja", "pkgconf", "pkg-config", "autoconf",
    "automake", "libtool", "m4", "bison", "flex", "gawk", "gnu-sed",
    "mpdecimal", "sqlite", "xz", "readline", "gdbm", "ncurses",
    "ca-certificates",
}

PREFERRED_TAGS = [
    "arm64_sequoia", "arm64_sonoma", "arm64_tahoe", "arm64_ventura",
    "arm64_monterey", "all",
]


def http_get_json(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {"User-Agent": "brew-cross-fetch/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_formula_meta(name, cache_dir: Path):
    meta_file = cache_dir / f"{name}.json"
    if meta_file.is_file():
        return json.loads(meta_file.read_text())
    data = http_get_json(f"https://formulae.brew.sh/api/formula/{name}.json")
    meta_file.write_text(json.dumps(data))
    return data


def resolve_closure(roots, cache_dir: Path):
    resolved = {}
    queue = list(roots)
    while queue:
        name = queue.pop(0)
        if name in resolved or name in SKIP_DEPS:
            continue
        meta = fetch_formula_meta(name, cache_dir)
        resolved[name] = meta
        for dep in meta.get("dependencies", []):
            if dep not in resolved and dep not in SKIP_DEPS:
                queue.append(dep)
    return resolved


def download_and_extract(name, meta, sysroot: Path, cache_dir: Path):
    files = meta.get("bottle", {}).get("stable", {}).get("files", {})
    chosen_tag, chosen = None, None
    for tag in PREFERRED_TAGS:
        if tag in files:
            chosen_tag, chosen = tag, files[tag]
            break
    if not chosen:
        for tag, info in files.items():
            if tag.startswith("arm64_"):
                chosen_tag, chosen = tag, info
                break
    if not chosen:
        raise RuntimeError(f"No arm64 bottle found for {name}: {list(files.keys())}")

    url = chosen["url"]
    sha = chosen["sha256"]
    tar_path = cache_dir / f"{name}-{chosen_tag}-{sha[:12]}.tar.gz"
    if not tar_path.is_file():
        repo_path = url.split("/v2/", 1)[1].split("/blobs/", 1)[0]
        tok = http_get_json(f"https://ghcr.io/token?service=ghcr.io&scope=repository:{repo_path}:pull")["token"]
        req = urllib.request.Request(url, headers={
            "Authorization": f"Bearer {tok}",
            "Accept": "application/vnd.oci.image.layer.v1.tar+gzip",
            "User-Agent": "brew-cross-fetch/1.0",
        })
        tmp = tar_path.with_suffix(".tmp")
        with urllib.request.urlopen(req, timeout=120) as resp, open(tmp, "wb") as fh:
            shutil.copyfileobj(resp, fh)
        tmp.rename(tar_path)

    cellar = sysroot / "Cellar"
    cellar.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tar_path, "r:gz") as tf:
        tf.extractall(cellar)
    return name, chosen_tag


def macho_id_and_deps(path: Path):
    id_out = subprocess.check_output(
        ["llvm-objdump", "--macho", "--dylib-id", str(path)], text=True, stderr=subprocess.DEVNULL
    )
    lib_id = None
    for ln in id_out.splitlines()[1:]:
        s = ln.strip()
        if s and not s.endswith(":"):
            lib_id = s.split(" (compatibility", 1)[0].strip()
            break
    dep_out = subprocess.check_output(
        ["llvm-objdump", "--macho", "--dylibs-used", str(path)], text=True, stderr=subprocess.DEVNULL
    )
    deps = []
    for ln in dep_out.splitlines()[1:]:
        s = ln.strip()
        if s and not s.endswith(":"):
            deps.append(s.split(" (compatibility", 1)[0].strip())
    return lib_id, deps


def rewrite_placeholder(s: str, sysroot: Path) -> str:
    return (
        s.replace("@@HOMEBREW_CELLAR@@", str(sysroot / "Cellar"))
         .replace("@@HOMEBREW_PREFIX@@", str(sysroot))
         .replace("@@HOMEBREW_OPT@@", str(sysroot / "opt"))
         .replace("/opt/homebrew/Cellar", str(sysroot / "Cellar"))
         .replace("/opt/homebrew/opt", str(sysroot / "opt"))
         .replace("/opt/homebrew", str(sysroot))
    )


def link_tree(src_dir: Path, dst_dir: Path):
    if not src_dir.is_dir():
        return
    for root, dirs, files in os.walk(src_dir):
        rel = Path(root).relative_to(src_dir)
        target_dir = dst_dir / rel
        target_dir.mkdir(parents=True, exist_ok=True)
        for name in files + dirs:
            s = Path(root) / name
            d = target_dir / name
            if s.is_dir() and not s.is_symlink():
                continue
            if d.exists() or d.is_symlink():
                d.unlink()
            os.symlink(s, d)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--cache", type=Path, required=True)
    args = ap.parse_args()

    sysroot = args.out.resolve()
    cache_dir = args.cache.resolve()
    cache_dir.mkdir(parents=True, exist_ok=True)

    if sysroot.exists():
        shutil.rmtree(sysroot)
    for sub in ("Cellar", "opt", "include", "lib/pkgconfig", "share/pkgconfig"):
        (sysroot / sub).mkdir(parents=True, exist_ok=True)

    print("Resolving Homebrew arm64 formula closure...", flush=True)
    root_formulas = resolve_closure(ROOT_FORMULAS, cache_dir)
    isolated_only = set()
    formulas = dict(root_formulas)
    for iso in ISOLATED_FORMULAS:
        iso_closure = resolve_closure([iso], cache_dir)
        for k, v in iso_closure.items():
            if k not in formulas:
                formulas[k] = v
                isolated_only.add(k)
    print(f"Resolved {len(formulas)} formulas ({len(isolated_only)} isolated: {sorted(isolated_only)})", flush=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        futs = [ex.submit(download_and_extract, k, v, sysroot, cache_dir) for k, v in sorted(formulas.items())]
        for fut in concurrent.futures.as_completed(futs):
            name, tag = fut.result()
            print(f"  extracted {name} ({tag})", flush=True)

    for pkg_dir in sorted((sysroot / "Cellar").iterdir()):
        if not pkg_dir.is_dir():
            continue
        vers = sorted(p for p in pkg_dir.iterdir() if p.is_dir())
        if not vers:
            continue
        keg = vers[-1]
        opt_link = sysroot / "opt" / pkg_dir.name
        if opt_link.exists() or opt_link.is_symlink():
            opt_link.unlink()
        os.symlink(keg, opt_link)

        for pc in list(keg.rglob("*.pc")) + list(keg.rglob("*.json")):
            if pc.is_symlink() or not pc.is_file():
                continue
            try:
                txt = pc.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            new_txt = rewrite_placeholder(txt, sysroot)
            if new_txt != txt:
                os.chmod(pc, 0o644)
                pc.write_text(new_txt, encoding="utf-8")

        if pkg_dir.name != "llvm@15":
            for dylib in keg.rglob("*.dylib"):
                if dylib.is_symlink() or not dylib.is_file():
                    continue
                os.chmod(dylib, 0o755)
                lib_id, deps = macho_id_and_deps(dylib)
                tool_args = []
                if lib_id:
                    new_id = rewrite_placeholder(lib_id, sysroot)
                    if new_id != lib_id:
                        tool_args += ["-id", new_id]
                for dep in deps:
                    new_dep = rewrite_placeholder(dep, sysroot)
                    if new_dep != dep:
                        tool_args += ["-change", dep, new_dep]
                if tool_args:
                    res = subprocess.run(
                        ["llvm-install-name-tool", *tool_args, str(dylib)],
                        capture_output=True, text=True,
                    )
                    if res.returncode != 0:
                        if "unsupported load command" in (res.stderr or ""):
                            print(f"  warning: skipping unsupported Mach-O load command in {dylib.name}: {res.stderr.strip()}", flush=True)
                        else:
                            raise subprocess.CalledProcessError(res.returncode, res.args, res.stdout, res.stderr)

        if pkg_dir.name not in isolated_only:
            for sub in ("include", "lib", "share", "etc"):
                link_tree(keg / sub, sysroot / sub)

    pcs = sorted(p.name for p in (sysroot / "lib/pkgconfig").glob("*.pc"))
    print(f"Homebrew arm64 sysroot ready at {sysroot} ({len(pcs)} .pc files)", flush=True)


if __name__ == "__main__":
    main()
