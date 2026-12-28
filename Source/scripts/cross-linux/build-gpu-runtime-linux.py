#!/usr/bin/env python3
"""Cross-compile VirtIO-GPU/Neptune (ANGLE, libepoxy, d3dmetal-native, DXMT, virglrenderer)
and out-of-process vTPM 2.0 (libtpms + swtpm) for Apple Silicon macOS on Linux.

Zero Xcode, zero macOS runner:
- ANGLE (libGLESv2.dylib + libEGL.dylib): parses ANGLE.xcodeproj targets and compiles with
  ANGLE's built-in mtl_internal_shaders_src_autogen.h (no Apple metal compiler needed).
- libepoxy, d3dmetal-native, virglrenderer: Meson cross-builds using darwin-arm64-cross.ini.
- DXMT (libdxmt-native.dylib): Meson cross-build linking isolated Homebrew arm64 llvm@15 and
  verifying/feeding SHA-256-pinned prebuilt Metal shaders via cross-bin/xcrun.
- swtpm: Autotools cross-build statically linking libtpms against isolated Homebrew openssl@3
  (kept strictly out of QEMU's PKG_CONFIG_PATH to preserve GPLv2 boundaries).
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

DEPLOY_TARGET = "13.0"
HOST_TRIPLE = "aarch64-apple-darwin"


def run(cmd, *, cwd=None, env=None):
    s = [str(c) for c in cmd]
    print("+", " ".join(s[:14]), ("..." if len(s) > 14 else ""), flush=True)
    subprocess.run(s, cwd=cwd, env=env, check=True)


def compute_gpu_stamp(repo: Path) -> str:
    h = hashlib.sha256()
    h.update(f"gpu-vtpm-v1\0target={DEPLOY_TARGET}\0".encode("utf-8"))
    manifest_p = repo / "Source/vendor/upstream-sources.json"
    h.update(manifest_p.read_bytes() + b"\0")
    for rel in (
        "Source/vendor/patches/webkit-angle-dylib-loader.patch",
        "Source/vendor/patches/d3dmetal-native-arm64-d3dm4.patch",
        "Source/vendor/patches/virglrenderer-metal-shared-shm.patch",
        "Source/prebuilt/dxmt-shaders/manifest.json",
    ):
        p = repo / rel
        if p.is_file():
            h.update(rel.encode("utf-8") + b"\0" + p.read_bytes() + b"\0")
    h.update(Path(__file__).read_bytes() + b"\0")
    return h.hexdigest()[:32]


def clone_and_patch(name: str, spec: dict, src_dir: Path, repo: Path) -> Path:
    dest = src_dir / name
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    url = spec["url"]
    commit = spec["commit"]
    branch = spec.get("branch")
    sparse_paths = spec.get("sparse_paths") or []

    run(["git", "init", "-q"], cwd=dest)
    run(["git", "remote", "add", "origin", url], cwd=dest)
    if sparse_paths:
        run(["git", "sparse-checkout", "init", "--cone"], cwd=dest)
        run(["git", "sparse-checkout", "set", *sparse_paths], cwd=dest)
    res = subprocess.run(["git", "fetch", "--depth=1", "--filter=tree:0", "origin", commit], cwd=dest)
    if res.returncode != 0:
        if branch:
            run(["git", "fetch", "--depth=1", "--filter=tree:0", "origin", branch], cwd=dest)
            subprocess.run(["git", "fetch", "--depth=1", "--filter=tree:0", "origin", commit], cwd=dest)
        else:
            run(["git", "fetch", "origin", commit], cwd=dest)
    run(["git", "checkout", "-q", "--detach", commit], cwd=dest)
    if not sparse_paths and (dest / ".gitmodules").is_file():
        sub = subprocess.run(["git", "submodule", "update", "--init", "--recursive", "--depth", "1"], cwd=dest)
        if sub.returncode != 0:
            run(["git", "submodule", "update", "--init", "--recursive"], cwd=dest)

    patches = list(spec.get("patches") or [])
    if spec.get("patch"):
        patches.append(spec["patch"])
    for prel in patches:
        ppath = (repo / prel).resolve()
        if not ppath.is_file():
            raise FileNotFoundError(f"Missing patch: {ppath}")
        run(["git", "apply", str(ppath)], cwd=dest)
    return dest


def parse_angle_pbxproj_sources(angle_root: Path, target_name: str) -> list[Path]:
    pbx = (angle_root / "ANGLE.xcodeproj/project.pbxproj").read_text(encoding="utf-8")
    file_refs = {}
    for m in re.finditer(r'([A-F0-9]{24})\s*/\*[^*]*\*/\s*=\s*\{[^}]*isa = PBXFileReference;([^}]*)\};', pbx, re.S):
        fid, body = m.group(1), m.group(2)
        pm = re.search(r'path = (?:"([^"]+)"|([^;\s]+));', body)
        sm = re.search(r'sourceTree = (?:"([^"]+)"|([^;\s]+));', body)
        if pm:
            file_refs[fid] = (pm.group(1) or pm.group(2), (sm.group(1) or sm.group(2)) if sm else "<group>")

    build_files = {}
    for m in re.finditer(r'([A-F0-9]{24})\s*/\*[^*]*\*/\s*=\s*\{isa = PBXBuildFile;\s*fileRef = ([A-F0-9]{24})[^;]*;([^}]*)\};', pbx, re.S):
        bfid, fref, rest = m.group(1), m.group(2), m.group(3)
        pf = re.search(r'platformFilters = \(([^)]*)\);', rest, re.S)
        filters = re.findall(r'[A-Za-z0-9_]+', pf.group(1)) if pf else []
        build_files[bfid] = (fref, filters)

    groups = {}
    child_to_parent = {}
    for m in re.finditer(r'\n\t\t([A-F0-9]{24}) /\* [^\n]* \*/ = \{\n\t\t\tisa = PBXGroup;\n(.*?)\n\t\t\};', pbx, re.S):
        gid, body = m.group(1), m.group(2)
        pm = re.search(r'path = (?:"([^"]+)"|([^;\s]+));', body)
        sm = re.search(r'sourceTree = (?:"([^"]+)"|([^;\s]+));', body)
        groups[gid] = ((pm.group(1) or pm.group(2)) if pm else "", (sm.group(1) or sm.group(2)) if sm else "<group>")
        cm = re.search(r'children = \((.*?)\);', body, re.S)
        if cm:
            for c in re.findall(r'([A-F0-9]{24})\s*/\*', cm.group(1)):
                child_to_parent[c] = gid

    def resolve_path(fid: str) -> str:
        p, st = file_refs[fid]
        if st == "SOURCE_ROOT":
            return p
        parts = [p]
        cur = child_to_parent.get(fid)
        while cur:
            gp, gst = groups.get(cur, ("", "<group>"))
            if gp:
                parts.append(gp)
            if gst == "SOURCE_ROOT":
                break
            cur = child_to_parent.get(cur)
        return "/".join(reversed(parts))

    tm = re.search(
        rf'\n\t\t([A-F0-9]{{24}}) /\* {re.escape(target_name)} \*/ = \{{\n\t\t\tisa = PBXNativeTarget;\n(.*?)\n\t\t\}};',
        pbx, re.S,
    )
    if not tm:
        raise RuntimeError(f"ANGLE target {target_name!r} not found in project.pbxproj")
    ph = re.search(r'([A-F0-9]{24}) /\* Sources \*/', tm.group(2)).group(1)
    pm = re.search(rf'\n\t\t{ph} /\* Sources \*/ = \{{\n(.*?)\n\t\t\}};', pbx, re.S)
    bfids = re.findall(r'([A-F0-9]{24})\s*/\*', pm.group(1))
    out = []
    for bfid in bfids:
        if bfid not in build_files:
            continue
        fref, filters = build_files[bfid]
        if fref not in file_refs:
            continue
        if filters and "macos" not in filters:
            continue
        rel = resolve_path(fref)
        p = angle_root / rel
        if not p.is_file():
            raise FileNotFoundError(f"ANGLE source missing: {p}")
        out.append(p)
    return out


def build_angle_cross(webkit_dir: Path, gpu_dir: Path, work: Path, bin_dir: Path, jobs: int) -> Path:
    print("--- Cross-compiling ANGLE (libGLESv2.dylib + libEGL.dylib) ---", flush=True)
    angle_root = webkit_dir / "Source/ThirdParty/ANGLE"
    angle_work = work / "angle-build"
    if angle_work.exists():
        shutil.rmtree(angle_work)
    (angle_work / "gles_obj").mkdir(parents=True)
    (angle_work / "egl_obj").mkdir(parents=True)

    cc = str(bin_dir / "darwin-clang")
    cxx = str(bin_dir / "darwin-clang++")

    common_incs = [
        f"-I{angle_root / 'WebKit'}",
        f"-I{angle_root / 'include'}",
        f"-I{angle_root / 'src'}",
        f"-I{angle_root / 'src/common/base'}",
        f"-I{angle_root / 'src/common/third_party/xxhash'}",
        f"-I{angle_root / 'third_party/zlib/google'}",
    ]
    gles_defs = [
        "-DNDEBUG",
        "-DLIBGLESV2_IMPLEMENTATION",
        "-DLIBANGLE_IMPLEMENTATION",
        "-DANGLE_CAPTURE_ENABLED=0",
        "-DANGLE_ENABLE_METAL",
        "-DANGLE_ENABLE_METAL_OWNERSHIP_IDENTITY",
        "-DANGLE_ENABLE_GLSL",
        "-DANGLE_ENABLE_ESSL",
        "-DANGLE_ENABLE_OPENGL",
        "-DANGLE_ENABLE_GL_DESKTOP_BACKEND",
        "-DANGLE_ENABLE_APPLE_WORKAROUNDS",
        "-DANGLE_ENABLE_CGL",
        "-DGL_SILENCE_DEPRECATION",
        '-DGL_APICALL=__attribute__((visibility("default")))',
        '-DGL_API=__attribute__((visibility("default")))',
    ]
    egl_defs = [
        "-DNDEBUG",
        '-DANGLE_DISPATCH_LIBRARY="GLESv2"',
        "-DANGLE_USE_EGL_LOADER",
        "-DLIBEGL_IMPLEMENTATION",
        '-DEGLAPI=__attribute__((visibility("default")))',
    ]

    gles_srcs = parse_angle_pbxproj_sources(angle_root, "ANGLE (dynamic)")
    egl_srcs = parse_angle_pbxproj_sources(angle_root, "EGL (dynamic)")
    print(f"ANGLE sources: libGLESv2={len(gles_srcs)}, libEGL={len(egl_srcs)}", flush=True)

    def compile_src(src: Path, obj_dir: Path, defs: list[str], extra_incs: list[str]) -> Path:
        rel = str(src.relative_to(angle_root)).replace("/", "_")
        obj = obj_dir / f"{rel}.o"
        suf = src.suffix.lower()
        base = [
            "-O2", "-w", f"-mmacosx-version-min={DEPLOY_TARGET}",
            "-fvisibility=hidden", "-fno-exceptions",
            *defs, *extra_incs,
        ]
        if suf == ".c":
            cmd = [cc, *base, "-c", str(src), "-o", str(obj)]
        elif suf == ".m":
            cmd = [cc, *base, "-fno-objc-arc", "-c", str(src), "-o", str(obj)]
        elif suf == ".mm":
            cmd = [cxx, "-std=c++20", "-fno-objc-arc", *base, "-c", str(src), "-o", str(obj)]
        else:
            cmd = [cxx, "-std=c++20", *base, "-c", str(src), "-o", str(obj)]
        subprocess.run(cmd, check=True)
        return obj

    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as ex:
        gles_futs = [ex.submit(compile_src, s, angle_work / "gles_obj", gles_defs, common_incs) for s in gles_srcs]
        egl_futs = [ex.submit(compile_src, s, angle_work / "egl_obj", egl_defs, common_incs) for s in egl_srcs]
        gles_objs = sorted(f.result() for f in gles_futs)
        egl_objs = sorted(f.result() for f in egl_futs)

    lib_dir = gpu_dir / "lib"
    lib_dir.mkdir(parents=True, exist_ok=True)
    gles_out = lib_dir / "libGLESv2.dylib"
    egl_out = lib_dir / "libEGL.dylib"

    gles_list = angle_work / "gles.filelist"
    gles_list.write_text("\n".join(str(o) for o in gles_objs) + "\n", encoding="utf-8")
    run([
        cxx, "-dynamiclib", f"-mmacosx-version-min={DEPLOY_TARGET}",
        "-install_name", "@loader_path/libGLESv2.dylib",
        "-Wl,-dead_strip",
        f"-Wl,-filelist,{gles_list}",
        "-framework", "QuartzCore", "-framework", "CoreGraphics",
        "-framework", "Foundation", "-framework", "IOSurface",
        "-framework", "Metal", "-framework", "IOKit", "-framework", "CoreFoundation",
        "-lz", "-lobjc",
        "-o", str(gles_out),
    ])
    run([
        cxx, "-dynamiclib", f"-mmacosx-version-min={DEPLOY_TARGET}",
        "-install_name", "@loader_path/libEGL.dylib",
        "-Wl,-dead_strip",
        *[str(o) for o in egl_objs],
        "-o", str(egl_out),
    ])

    angle_inc_dst = gpu_dir / "include/angle"
    if angle_inc_dst.exists():
        shutil.rmtree(angle_inc_dst)
    shutil.copytree(angle_root / "include", angle_inc_dst)
    print(
        f"Built ANGLE: libGLESv2.dylib ({gles_out.stat().st_size/(1024*1024):.2f} MiB), "
        f"libEGL.dylib ({egl_out.stat().st_size/1024:.1f} KiB)",
        flush=True,
    )
    return angle_inc_dst


def ensure_sdk_pkgconfig(work: Path, sdk: Path) -> Path:
    sdk_pc = work / "sdk-pkgconfig"
    sdk_pc.mkdir(parents=True, exist_ok=True)
    defaults = {
        "libffi.pc": (
            f"prefix={sdk}/usr\n"
            "Name: libffi\n"
            "Description: Library supporting Foreign Function Interfaces (macOS SDK)\n"
            "Version: 3.4-rc1\n"
            "Libs: -lffi\n"
            f"Cflags: -I{sdk}/usr/include/ffi\n"
        ),
        "zlib.pc": (
            f"prefix={sdk}/usr\n"
            "Name: zlib\n"
            "Description: zlib compression library (macOS SDK)\n"
            "Version: 1.2.12\n"
            "Libs: -lz\n"
            "Cflags:\n"
        ),
    }
    for name, body in defaults.items():
        p = sdk_pc / name
        if not p.is_file():
            p.write_text(body, encoding="utf-8")
    return sdk_pc


def build_vtpm_cross(libtpms_dir: Path, swtpm_dir: Path, gpu_dir: Path, brew: Path, bin_dir: Path, sdk_pc: Path, jobs: int):
    print("--- Cross-compiling out-of-process vTPM 2.0 (static libtpms + swtpm) ---", flush=True)
    openssl_prefix = brew / "opt/openssl@3"
    if not (openssl_prefix / "lib/pkgconfig/libcrypto.pc").is_file():
        raise FileNotFoundError(f"Missing isolated openssl@3 in brew sysroot: {openssl_prefix}")
    jflag = f"-j{max(1, jobs)}"

    with tempfile.TemporaryDirectory(prefix="vim-vtpm-cross-") as tmp:
        stage = Path(tmp) / "stage"
        stage.mkdir(parents=True)

        vtpm_pkgcfg = Path(tmp) / "vtpm-pkg-config"
        pc_path = f"{stage}/lib/pkgconfig:{openssl_prefix}/lib/pkgconfig:{brew}/lib/pkgconfig:{brew}/share/pkgconfig:{sdk_pc}"
        vtpm_pkgcfg.write_text(
            "#!/usr/bin/env bash\n"
            f'export PKG_CONFIG_LIBDIR="{pc_path}"\n'
            f'export PKG_CONFIG_PATH="{pc_path}"\n'
            'exec /usr/bin/pkg-config "$@"\n',
            encoding="utf-8",
        )
        vtpm_pkgcfg.chmod(0o755)

        env = dict(os.environ)
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["CC"] = str(bin_dir / "darwin-clang")
        env["AR"] = str(bin_dir / "darwin-ar")
        env["RANLIB"] = str(bin_dir / "darwin-ranlib")
        env["PKG_CONFIG"] = str(vtpm_pkgcfg)
        env["PKG_CONFIG_LIBDIR"] = pc_path
        env["PKG_CONFIG_PATH"] = pc_path
        env["CPPFLAGS"] = f"-I{openssl_prefix}/include -I{brew}/include"
        env["CFLAGS"] = f"-O2 -mmacosx-version-min={DEPLOY_TARGET}"
        env["LDFLAGS"] = f"-L{openssl_prefix}/lib -L{brew}/lib -mmacosx-version-min={DEPLOY_TARGET}"
        env["MACOSX_DEPLOYMENT_TARGET"] = DEPLOY_TARGET
        env["NOCONFIGURE"] = "1"
        env["ac_cv_func_malloc_0_nonnull"] = "yes"
        env["ac_cv_func_realloc_0_nonnull"] = "yes"

        # 1. Static TPM 2.0 libtpms
        run(["./autogen.sh"], cwd=libtpms_dir, env=env)
        lt_build = libtpms_dir / "build-cross"
        lt_build.mkdir(parents=True, exist_ok=True)
        run([
            str(libtpms_dir / "configure"),
            f"--host={HOST_TRIPLE}",
            f"--prefix={stage}",
            "--with-openssl", "--without-tpm1", "--with-tpm2",
            "--disable-shared", "--enable-static",
        ], cwd=lt_build, env=env)
        run(["make", jflag], cwd=lt_build, env=env)
        run(["make", "install"], cwd=lt_build, env=env)

        # 2. swtpm daemon binary only
        run(["./autogen.sh"], cwd=swtpm_dir, env=env)
        sw_build = swtpm_dir / "build-cross"
        sw_build.mkdir(parents=True, exist_ok=True)
        run([
            str(swtpm_dir / "configure"),
            f"--host={HOST_TRIPLE}",
            f"--prefix={stage}",
            "--with-openssl", "--without-gnutls", "--without-seccomp",
            "--without-cuse", "--without-selinux",
            "--disable-tests", "--disable-shared", "--enable-static",
        ], cwd=sw_build, env=env)
        run(["make", "-C", "src/utils", jflag], cwd=sw_build, env=env)
        run(["make", "-C", "src/swtpm", jflag, "swtpm"], cwd=sw_build, env=env)

        swtpm_bin = sw_build / "src/swtpm/swtpm"
        if not swtpm_bin.is_file():
            raise FileNotFoundError(f"swtpm missing after build: {swtpm_bin}")

        deps_out = subprocess.check_output(
            ["llvm-objdump", "--macho", "--dylibs-used", str(swtpm_bin)], text=True
        )
        for ln in deps_out.splitlines()[1:]:
            dep = ln.strip().split(" (compatibility", 1)[0].strip().lower()
            if "libtpms" in dep or "libswtpm" in dep:
                raise RuntimeError(f"swtpm dynamically linked {dep} instead of static libtpms")

        libexec = gpu_dir / "libexec"
        libexec.mkdir(parents=True, exist_ok=True)
        dst = libexec / "swtpm"
        shutil.copyfile(swtpm_bin, dst)
        dst.chmod(0o755)
        print(f"Built swtpm ({dst.stat().st_size / 1024:.1f} KiB)", flush=True)


def build_gpu_and_vtpm_runtime(
    repo: Path, work: Path, sdk: Path, brew: Path, bin_dir: Path, cross_ini: Path, gpu_dir: Path, jobs: int
) -> Path:
    print("=== [Stage 2.5] Cross-compiling VirtIO-GPU/Neptune + vTPM Runtime ===", flush=True)
    gpu_dir.mkdir(parents=True, exist_ok=True)
    stamp = compute_gpu_stamp(repo)
    stamp_file = gpu_dir / ".build-stamp"
    required = (
        gpu_dir / "lib/libEGL.dylib",
        gpu_dir / "lib/libGLESv2.dylib",
        gpu_dir / "lib/libepoxy.0.dylib",
        gpu_dir / "lib/libd3dmetal-native.dylib",
        gpu_dir / "lib/libdxmt-native.dylib",
        gpu_dir / "lib/libvirglrenderer.1.dylib",
        gpu_dir / "lib/pkgconfig/epoxy.pc",
        gpu_dir / "lib/pkgconfig/virglrenderer.pc",
        gpu_dir / "libexec/virgl_render_server",
        gpu_dir / "libexec/swtpm",
        gpu_dir / "include/angle/EGL/egl.h",
    )
    if (
        stamp_file.is_file()
        and stamp_file.read_text(encoding="utf-8").strip() == stamp
        and all(p.is_file() for p in required)
    ):
        print(f"Reusing cached GPU+vTPM runtime in {gpu_dir} (stamp={stamp[:12]})", flush=True)
        return gpu_dir

    manifest = json.loads((repo / "Source/vendor/upstream-sources.json").read_text(encoding="utf-8"))
    src_dir = work / "gpu-src"
    if src_dir.exists():
        shutil.rmtree(src_dir)
    src_dir.mkdir(parents=True)

    # Clear previous partial outputs in gpu_dir (keep parent)
    for sub in ("lib", "libexec", "include", "share"):
        p = gpu_dir / sub
        if p.exists():
            shutil.rmtree(p)

    # Dedicated pkg-config wrapper that sees gpu_dir/lib/pkgconfig + brew/lib/pkgconfig + sdk-pkgconfig (NEVER openssl@3)
    sdk_pc = ensure_sdk_pkgconfig(work, sdk)
    gpu_pkgcfg = work / "cross-bin/darwin-gpu-pkg-config"
    gpu_pkgcfg.write_text(
        "#!/usr/bin/env bash\n"
        f'export PKG_CONFIG_LIBDIR="{gpu_dir}/lib/pkgconfig:{brew}/lib/pkgconfig:{brew}/share/pkgconfig:{sdk_pc}"\n'
        f'export PKG_CONFIG_PATH="{gpu_dir}/lib/pkgconfig:{brew}/lib/pkgconfig:{brew}/share/pkgconfig:{sdk_pc}"\n'
        'exec /usr/bin/pkg-config "$@"\n',
        encoding="utf-8",
    )
    gpu_pkgcfg.chmod(0o755)

    gpu_cross_ini = work / "darwin-arm64-gpu-cross.ini"
    gpu_cross_ini.write_text(
        cross_ini.read_text(encoding="utf-8").replace(
            f"{bin_dir}/darwin-pkg-config", str(gpu_pkgcfg)
        ),
        encoding="utf-8",
    )

    meson_env = dict(os.environ)
    meson_env["PATH"] = f"{bin_dir}:{meson_env.get('PATH', '')}"
    meson_env["MACOSX_DEPLOYMENT_TARGET"] = DEPLOY_TARGET

    # 1. ANGLE (libGLESv2.dylib + libEGL.dylib + include/angle)
    webkit_dir = clone_and_patch("WebKit", manifest["webkit_angle"], src_dir, repo)
    angle_inc = build_angle_cross(webkit_dir, gpu_dir, work, bin_dir, jobs)

    # 2. libepoxy
    print("--- Cross-compiling libepoxy ---", flush=True)
    epoxy_dir = clone_and_patch("libepoxy", manifest["libepoxy"], src_dir, repo)
    run([
        "meson", "setup", "build-cross",
        "--cross-file", str(gpu_cross_ini),
        "--buildtype", "release",
        f"-Dc_args=-I{angle_inc} -mmacosx-version-min={DEPLOY_TARGET}",
        "-Degl=yes", "-Dx11=false", "-Dtests=false",
        f"-Dprefix={gpu_dir}",
    ], cwd=epoxy_dir, env=meson_env)
    run(["ninja", "-C", "build-cross", f"-j{jobs}", "install"], cwd=epoxy_dir, env=meson_env)

    # 3. d3dmetal-native
    print("--- Cross-compiling libd3dmetal-native.dylib ---", flush=True)
    d3dm_dir = clone_and_patch("d3dmetal-native", manifest["d3dmetal_native"], src_dir, repo)
    run([
        "meson", "setup", "build-cross",
        "--cross-file", str(gpu_cross_ini),
        "--buildtype", "release",
        "-Dtests=disabled",
        "-Ddev_framework_path=/Library/Frameworks/D3DMetal.framework/Versions/A/D3DMetal",
        f"-Dprefix={gpu_dir}",
    ], cwd=d3dm_dir, env=meson_env)
    run(["ninja", "-C", "build-cross", f"-j{jobs}", "install"], cwd=d3dm_dir, env=meson_env)

    # 4. DXMT (libdxmt-native.dylib)
    print("--- Cross-compiling libdxmt-native.dylib ---", flush=True)
    llvm15 = brew / "opt/llvm@15"
    if not (llvm15 / "lib").is_dir():
        raise FileNotFoundError(f"Missing isolated llvm@15 in brew sysroot: {llvm15}")
    zstd_a = brew / "opt/zstd/lib/libzstd.a"
    unwind_a = llvm15 / "lib/libunwind.a"
    extra_dxmt_links = [str(p) for p in (zstd_a, unwind_a) if p.is_file()]

    dxmt_dir = clone_and_patch("dxmt", manifest["dxmt"], src_dir, repo)
    dxmt_cross_ini = work / "darwin-arm64-dxmt-cross.ini"
    extra_link_repr = "".join(f", '{p}'" for p in extra_dxmt_links)
    dxmt_ini_txt = gpu_cross_ini.read_text(encoding="utf-8")
    dxmt_ini_txt = dxmt_ini_txt.replace(
        f"cpp_link_args = ['-L{brew}/lib', '-mmacosx-version-min={DEPLOY_TARGET}']",
        f"cpp_link_args = ['-L{brew}/lib', '-L{llvm15}/lib', '-mmacosx-version-min={DEPLOY_TARGET}'{extra_link_repr}]",
    )
    dxmt_cross_ini.write_text(dxmt_ini_txt, encoding="utf-8")

    dxmt_env = dict(meson_env)
    dxmt_env["VIM_DXMT_PREBUILT_SHADERS"] = str(repo / "Source/prebuilt/dxmt-shaders")
    run([
        "meson", "setup", "build-cross",
        "--cross-file", str(dxmt_cross_ini),
        "--buildtype", "release",
        f"-Dnative_llvm_path={llvm15}",
        f"-Dprefix={gpu_dir}",
    ], cwd=dxmt_dir, env=dxmt_env)
    run(["ninja", "-C", "build-cross", f"-j{jobs}", "install"], cwd=dxmt_dir, env=dxmt_env)

    # 5. virglrenderer (libvirglrenderer.1.dylib + libexec/virgl_render_server)
    print("--- Cross-compiling virglrenderer + virgl_render_server ---", flush=True)
    virgl_dir = clone_and_patch("virglrenderer", manifest["virglrenderer"], src_dir, repo)
    run([
        "meson", "setup", "build-cross",
        "--cross-file", str(gpu_cross_ini),
        "--buildtype", "release",
        f"-Dc_args=-I{angle_inc} -I{gpu_dir}/include -I{brew}/include -Wno-gnu-zero-variadic-macro-arguments -mmacosx-version-min={DEPLOY_TARGET}",
        "-Dvenus=true",
        "-Dneptune=true",
        "-Drender-server-worker=process",
        "-Dcheck-gl-errors=false",
        "-Dtests=false",
        f"-Dprefix={gpu_dir}",
    ], cwd=virgl_dir, env=meson_env)
    run(["ninja", "-C", "build-cross", f"-j{jobs}", "install"], cwd=virgl_dir, env=meson_env)

    # 6. Out-of-process vTPM 2.0 (swtpm + static libtpms)
    libtpms_dir = clone_and_patch("libtpms", manifest["libtpms"], src_dir, repo)
    swtpm_dir = clone_and_patch("swtpm", manifest["swtpm"], src_dir, repo)
    build_vtpm_cross(libtpms_dir, swtpm_dir, gpu_dir, brew, bin_dir, sdk_pc, jobs)

    # Verify all outputs exist before stamping cache
    missing = [str(p) for p in required if not p.is_file()]
    if missing:
        raise RuntimeError(f"GPU+vTPM cross-build missing outputs: {missing}")
    stamp_file.write_text(stamp + "\n", encoding="utf-8")
    print(f"Built & cached GPU+vTPM runtime in {gpu_dir} (stamp={stamp[:12]})", flush=True)
    return gpu_dir


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--sdk", type=Path, required=True)
    ap.add_argument("--brew-sysroot", type=Path, required=True)
    ap.add_argument("--bin-dir", type=Path, required=True)
    ap.add_argument("--cross-ini", type=Path, required=True)
    ap.add_argument("--gpu-runtime", type=Path, required=True)
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    args = ap.parse_args()
    build_gpu_and_vtpm_runtime(
        args.repo.resolve(), args.work.resolve(), args.sdk.resolve(),
        args.brew_sysroot.resolve(), args.bin_dir.resolve(), args.cross_ini.resolve(),
        args.gpu_runtime.resolve(), args.jobs,
    )


if __name__ == "__main__":
    main()
