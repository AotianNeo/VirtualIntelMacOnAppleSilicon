#!/usr/bin/env python3
"""Cross-compile self-contained arm64 macOS vim-deploy helper on Linux (no macOS host required).

Mirrors Source/tools/ntdeploy/build.sh: statically links ntfs-3g, hivex, wimlib,
libmspack, and FatFs against Darwin arm64 (macOS 13.0) with CoreFoundation, iconv, and zlib.
"""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import urllib.request

DEPLOY_TARGET = "13.0"
HOST_TRIPLE = "aarch64-apple-darwin"

TARBALLS = [
    ("ntfs.tgz", "https://www.tuxera.com/opensource/ntfs-3g_ntfsprogs-2022.10.3.tgz",
     "f20e36ee68074b845e3629e6bced4706ad053804cbaf062fbae60738f854170c"),
    ("wim.tar.gz", "https://wimlib.net/downloads/wimlib-1.14.4.tar.gz",
     "3633db2b6c8b255eb86d3bf3df3059796bd1f08e50b8c9728c7eb66662e51300"),
    ("hivex.tgz", "https://download.libguestfs.org/hivex/hivex-1.3.24.tar.gz",
     "a52fa45cecc9a78adb2d28605d68261e4f1fd4514a778a5473013d2ccc8a193c"),
    ("mspack.tar.gz", "https://github.com/kyz/libmspack/archive/refs/tags/v1.11.tar.gz",
     "284e0e51fee991c40e8cbbc0f5e635f99722796a3642a14397989fc00b862f72"),
    ("ff15.zip", "https://elm-chan.org/fsw/ff/arc/ff15.zip",
     "e0d76654d877e6c74be5ea3c395808794d495169514e98cbf6046168b8f4f070"),
]


def run(cmd, *, cwd=None, env=None):
    s = [str(c) for c in cmd]
    print("+", " ".join(s[:14]), ("..." if len(s) > 14 else ""), flush=True)
    subprocess.run(s, cwd=cwd, env=env, check=True)


def compute_stamp(repo: Path) -> str:
    h = hashlib.sha256()
    h.update(f"ntdeploy-v1\0target={DEPLOY_TARGET}\0".encode("utf-8"))
    for name, _url, sha in TARBALLS:
        h.update(f"{name}={sha}\0".encode("utf-8"))
    nt_dir = repo / "Source/tools/ntdeploy"
    for p in sorted(nt_dir.rglob("*")):
        if p.is_file():
            h.update(str(p.relative_to(nt_dir)).encode("utf-8") + b"\0" + p.read_bytes() + b"\0")
    return h.hexdigest()[:32]


def fetch_verified(name: str, url: str, expected_sha: str, dl_dir: Path) -> Path:
    dest = dl_dir / name
    if dest.is_file():
        actual = hashlib.sha256(dest.read_bytes()).hexdigest()
        if actual == expected_sha:
            return dest
        dest.unlink()
    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": "ChimeraVM-cross-ntdeploy/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp, open(tmp, "wb") as fh:
        shutil.copyfileobj(resp, fh)
    actual = hashlib.sha256(tmp.read_bytes()).hexdigest()
    if actual != expected_sha:
        tmp.unlink(missing_ok=True)
        raise RuntimeError(f"SHA-256 mismatch for {name}: expected {expected_sha}, got {actual}")
    tmp.rename(dest)
    return dest


def build_ntdeploy(repo: Path, work: Path, sdk: Path, bin_dir: Path, cache_dir: Path, jobs: int) -> Path:
    print("=== [Stage 1.5] Cross-compiling vim-deploy (ntfs-3g + hivex + wimlib + libmspack + FatFs) ===", flush=True)
    cache_dir.mkdir(parents=True, exist_ok=True)
    stamp = compute_stamp(repo)
    stamp_file = cache_dir / ".build-stamp"
    cached_bin = cache_dir / "vim-deploy"
    cached_lic = cache_dir / "licenses"
    if (
        stamp_file.is_file()
        and stamp_file.read_text(encoding="utf-8").strip() == stamp
        and cached_bin.is_file()
        and (cached_lic / "wimlib.txt").is_file()
    ):
        print(f"Reusing cached vim-deploy in {cache_dir} (stamp={stamp[:12]})", flush=True)
        return cache_dir

    dl_dir = cache_dir / "downloads"
    dl_dir.mkdir(parents=True, exist_ok=True)
    fetched = {}
    for name, url, sha in TARBALLS:
        fetched[name] = fetch_verified(name, url, sha, dl_dir)

    w = work / "ntdeploy-build"
    if w.exists():
        shutil.rmtree(w)
    w.mkdir(parents=True)

    cc = str(bin_dir / "darwin-clang")
    ar = str(bin_dir / "darwin-ar")
    ranlib = str(bin_dir / "darwin-ranlib")
    prefix = w / "lib"
    pc_dir = prefix / "lib/pkgconfig"
    pc_dir.mkdir(parents=True, exist_ok=True)

    # Provide a Darwin-SDK libxml-2.0.pc so wimlib/hivex find Apple's system libxml2
    # without touching Linux /usr/include/libxml2.
    (pc_dir / "libxml-2.0.pc").write_text(
        f"prefix={sdk}/usr\n"
        "exec_prefix=${prefix}\n"
        "libdir=${exec_prefix}/lib\n"
        f"includedir={sdk}/usr/include/libxml2\n\n"
        "Name: libXML\n"
        "Version: 2.9.13\n"
        "Description: Apple SDK libxml2\n"
        "Libs: -lxml2\n"
        "Cflags: -I${includedir}\n",
        encoding="utf-8",
    )

    # Wrapper pkg-config isolated strictly to our ntdeploy prefix + Apple SDK
    nt_pkgcfg = w / "ntdeploy-pkg-config"
    nt_pkgcfg.write_text(
        "#!/usr/bin/env bash\n"
        f'export PKG_CONFIG_LIBDIR="{pc_dir}:{sdk}/usr/lib/pkgconfig"\n'
        f'export PKG_CONFIG_PATH="{pc_dir}:{sdk}/usr/lib/pkgconfig"\n'
        'exec /usr/bin/pkg-config "$@"\n',
        encoding="utf-8",
    )
    nt_pkgcfg.chmod(0o755)

    base_cflags = (
        f"-O2 -mmacosx-version-min={DEPLOY_TARGET} "
        "-Wno-error=implicit-function-declaration "
        "-Wno-error=incompatible-function-pointer-types "
        "-Wno-error=int-conversion"
    )
    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env["CC"] = cc
    env["AR"] = ar
    env["RANLIB"] = ranlib
    env["PKG_CONFIG"] = str(nt_pkgcfg)
    env["PKG_CONFIG_LIBDIR"] = f"{pc_dir}:{sdk}/usr/lib/pkgconfig"
    env["PKG_CONFIG_PATH"] = f"{pc_dir}:{sdk}/usr/lib/pkgconfig"
    env["CFLAGS"] = base_cflags
    env["LDFLAGS"] = f"-mmacosx-version-min={DEPLOY_TARGET}"
    env["MACOSX_DEPLOYMENT_TARGET"] = DEPLOY_TARGET
    # Prevent autotools from substituting rpl_malloc/rpl_realloc during cross-configure.
    env["ac_cv_func_malloc_0_nonnull"] = "yes"
    env["ac_cv_func_realloc_0_nonnull"] = "yes"
    env["ac_cv_func_memcmp_working"] = "yes"
    env["gl_cv_func_working_mktime"] = "yes"

    jflag = f"-j{max(1, jobs)}"

    # 1. ntfs-3g (libntfs-3g + mkntfs helper objects)
    run(["tar", "xf", str(fetched["ntfs.tgz"])], cwd=w)
    n_dir = w / "ntfs-3g_ntfsprogs-2022.10.3"
    run([
        "./configure", f"--host={HOST_TRIPLE}", f"--prefix={prefix}",
        "--disable-shared", "--enable-static",
        "--disable-ntfs-3g", "--disable-mount-helper", "--disable-plugins", "--disable-crypto",
    ], cwd=n_dir, env=env)
    run(["make", jflag, "-C", "libntfs-3g"], cwd=n_dir, env=env)
    run(["make", jflag, "-C", "ntfsprogs", "mkntfs"], cwd=n_dir, env=env)
    run(["make", "-C", "include", "install"], cwd=n_dir, env=env)
    shutil.copyfile(n_dir / "libntfs-3g/libntfs-3g.pc", pc_dir / "libntfs-3g.pc")
    shutil.copyfile(n_dir / "libntfs-3g/.libs/libntfs-3g.a", prefix / "lib/libntfs-3g.a")

    # 2. hivex (static libhivex + gnulib)
    run(["tar", "xf", str(fetched["hivex.tgz"])], cwd=w)
    h_dir = w / "hivex-1.3.24"
    run([
        "./configure", f"--host={HOST_TRIPLE}", f"--prefix={prefix}",
        "--disable-shared", "--enable-static",
        "--disable-ocaml", "--disable-perl", "--disable-python", "--disable-ruby", "--disable-nls",
    ], cwd=h_dir, env=env)
    run(["make", jflag, "-C", "gnulib/lib"], cwd=h_dir, env=env)
    run(["make", jflag, "-C", "lib"], cwd=h_dir, env=env)

    # 3. wimlib (static libwim with strict NTFS EA rejection + symbol rename)
    run(["tar", "xf", str(fetched["wim.tar.gz"])], cwd=w)
    m_dir = w / "wimlib-1.14.4"
    extract_c = m_dir / "src/extract.c"
    ext_txt = extract_c.read_text(encoding="utf-8")
    anchor = 'WARNING("Ignoring extended attributes of'
    idx = ext_txt.find(anchor)
    if idx < 0:
        raise RuntimeError("Missing wimlib extract.c EA warning anchor")
    line_start = ext_txt.rfind("\n", 0, idx) + 1
    patch_line = (
        '\tif (extract_flags & WIMLIB_EXTRACT_FLAG_NTFS) { '
        'ERROR("NTFS extended attributes are unsupported"); return WIMLIB_ERR_UNSUPPORTED; }\n'
    )
    extract_c.write_text(ext_txt[:line_start] + patch_line + ext_txt[line_start:], encoding="utf-8")

    wim_env = dict(env)
    wim_env["CPPFLAGS"] = (
        "-Dfull_read=vim_wim_full_read -Dfull_write=vim_wim_full_write "
        "-Dsafe_read=vim_wim_safe_read -Dsafe_write=vim_wim_safe_write "
        f"-I{prefix}/include"
    )
    wim_env["LDFLAGS"] = f"-L{prefix}/lib -mmacosx-version-min={DEPLOY_TARGET}"
    run([
        "./configure", f"--host={HOST_TRIPLE}", f"--prefix={prefix}",
        "--enable-static", "--disable-shared", "--without-fuse",
    ], cwd=m_dir, env=wim_env)
    run(["make", jflag, "libwim.la"], cwd=m_dir, env=wim_env)

    # 4. FatFs
    run(["unzip", "-oq", str(fetched["ff15.zip"]), "source/*"], cwd=w)
    ffconf = w / "source/ffconf.h"
    ff_txt = ffconf.read_text(encoding="utf-8")
    import re
    ff_txt = re.sub(r"^(#define FF_(?:USE_MKFS|USE_LFN|FS_NORTC))[ \t]+[0-9]+", r"\1 1", ff_txt, flags=re.M)
    ff_txt = re.sub(r"^(#define FF_CODE_PAGE)[ \t]+[0-9]+", r"\1 437", ff_txt, flags=re.M)
    ffconf.write_text(ff_txt, encoding="utf-8")
    run([cc, "-O2", f"-mmacosx-version-min={DEPLOY_TARGET}", "-c", "source/ff.c", "source/ffunicode.c"], cwd=w)

    # 5. libmspack
    run(["tar", "xf", str(fetched["mspack.tar.gz"])], cwd=w)
    p_dir = w / "libmspack-1.11/libmspack"
    msp_obj = w / "mspack-obj"
    msp_obj.mkdir(parents=True, exist_ok=True)
    msp_objs = []
    for src_name in ("system", "cabd", "lzxd", "mszipd", "qtmd", "szddd", "kwajd", "lzssd"):
        o = msp_obj / f"{src_name}.o"
        run([
            cc, "-O2", f"-mmacosx-version-min={DEPLOY_TARGET}",
            f"-I{p_dir / 'mspack'}", "-c", str(p_dir / f"mspack/{src_name}.c"), "-o", str(o),
        ])
        msp_objs.append(str(o))
    run([ar, "rcs", str(w / "libmspack.a"), *msp_objs])

    # 6. Patched mkntfs.c (NTFS 3.0 for Win2000 + NTFS 3.1 for XP+)
    mk_c = w / "mk.c"
    shutil.copyfile(n_dir / "ntfsprogs/mkntfs.c", mk_c)
    s = mk_c.read_text(encoding="utf-8")
    replacements = (
        ('\t\tif ((type == AT_DATA)\n\t\t    && (m->mft_record_number\n\t\t\t\t == const_cpu_to_le32(FILE_LogFile)))',
         '\t\tif ((type == AT_DATA)\n\t\t    && (m == (MFT_RECORD *)(g_buf + FILE_LogFile * g_vol->mft_record_size)))'),
        ('\t\t\tm->mft_record_number = cpu_to_le32(i);',
         '\t\t\tif (g_vol->minor_ver >= 1) m->mft_record_number = cpu_to_le32(i);'),
        ('\tg_vol->major_ver = 3;\n\tg_vol->minor_ver = 1;',
         '\textern u8 vim_ntfs_minor;\n\tg_vol->major_ver = 3;\n\tg_vol->minor_ver = vim_ntfs_minor;'),
    )
    for old, new in replacements:
        if old not in s:
            raise RuntimeError(f"mkntfs patch anchor missing: {old!r}")
        s = s.replace(old, new, 1)
    mk_c.write_text(s, encoding="utf-8")

    run([
        cc, "-O2", f"-mmacosx-version-min={DEPLOY_TARGET}",
        f"-I{n_dir}", f"-I{n_dir}/include", f"-I{n_dir}/include/ntfs-3g", f"-I{n_dir}/ntfsprogs",
        "-DHAVE_CONFIG_H", "-Dmain=vim_mkntfs", "-c", str(mk_c), "-o", str(w / "mk.o"),
    ])

    # 7. Link vim-deploy
    nt_dir = repo / "Source/tools/ntdeploy"
    nt_srcs = sorted(str(p) for p in nt_dir.glob("*.c"))
    out_bin = w / "vim-deploy"
    run([
        cc, "-O2", "-Wall", "-Wextra", "-Werror",
        f"-mmacosx-version-min={DEPLOY_TARGET}",
        f"-I{n_dir}", "-DHAVE_CONFIG_H",
        f"-I{prefix}/include", f"-I{w}/source",
        f"-I{m_dir}/include", f"-I{h_dir}/include", f"-I{p_dir}/mspack",
        *nt_srcs,
        str(w / "mk.o"),
        str(n_dir / "ntfsprogs/mkntfs-attrdef.o"),
        str(n_dir / "ntfsprogs/mkntfs-boot.o"),
        str(n_dir / "ntfsprogs/mkntfs-sd.o"),
        str(n_dir / "ntfsprogs/mkntfs-utils.o"),
        str(w / "ff.o"), str(w / "ffunicode.o"),
        str(m_dir / ".libs/libwim.a"),
        str(prefix / "lib/libntfs-3g.a"),
        str(h_dir / "lib/.libs/libhivex.a"),
        str(h_dir / "gnulib/lib/.libs/libgnu.a"),
        str(w / "libmspack.a"),
        "-framework", "CoreFoundation", "-liconv", "-lz",
        "-o", str(out_bin),
    ])

    # 8. Stage binary + licenses into cache_dir
    if cached_lic.exists():
        shutil.rmtree(cached_lic)
    cached_lic.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(out_bin, cached_bin)
    cached_bin.chmod(0o755)
    shutil.copyfile(n_dir / "COPYING", cached_lic / "ntfs-3g.txt")
    shutil.copyfile(n_dir / "COPYING.LIB", cached_lic / "ntfs-3g-lib.txt")
    shutil.copyfile(m_dir / "COPYING", cached_lic / "wimlib.txt")
    shutil.copyfile(m_dir / "COPYING.GPLv3", cached_lic / "GPLv3.txt")
    shutil.copyfile(m_dir / "COPYING.LGPLv3", cached_lic / "LGPLv3.txt")
    shutil.copyfile(h_dir / "LICENSE", cached_lic / "hivex.txt")
    shutil.copyfile(p_dir / "COPYING.LIB", cached_lic / "libmspack.txt")
    ff_head = "\n".join((w / "source/ff.c").read_text(encoding="utf-8").splitlines()[:19]) + "\n"
    (cached_lic / "FatFs.txt").write_text(ff_head, encoding="utf-8")
    shutil.copyfile(repo / "Source/vendor/qemu/pc-bios/edk2-licenses.txt", cached_lic / "edk2.txt")

    stamp_file.write_text(stamp + "\n", encoding="utf-8")
    print(f"Built & cached vim-deploy ({cached_bin.stat().st_size / 1024:.1f} KiB, stamp={stamp[:12]})", flush=True)
    return cache_dir


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--sdk", type=Path, required=True)
    ap.add_argument("--bin-dir", type=Path, required=True)
    ap.add_argument("--cache-dir", type=Path, required=True)
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    args = ap.parse_args()
    build_ntdeploy(args.repo.resolve(), args.work.resolve(), args.sdk.resolve(), args.bin_dir.resolve(), args.cache_dir.resolve(), args.jobs)


if __name__ == "__main__":
    main()
