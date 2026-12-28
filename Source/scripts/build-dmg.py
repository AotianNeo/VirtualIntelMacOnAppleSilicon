#!/usr/bin/env python3
"""Deterministic, headless-safe Apple-aesthetic DMG builder for ChimeraVM.

Builds a Retina-crisp (@1x + @2x HiDPI TIFF) drag-and-drop macOS installer DMG
with a custom volume icon and pure-Python deterministic .DS_Store layout.
Requires zero third-party Python packages and zero Finder GUI/AppleScript
interaction, so it behaves identically on local macOS and headless CI runners.

CLI contract:
    python3 Source/scripts/build-dmg.py \
        --app <path/to/ChimeraVM.app> \
        --output <path/to/ChimeraVM.dmg> \
        [--volume-name "ChimeraVM"] \
        [--signing-identity <id>]
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import math
import os
import plistlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)
import build_signing

# Logical Finder content-area geometry (points)
WINDOW_WIDTH = 660
WINDOW_HEIGHT = 400
WINDOW_TITLEBAR_HEIGHT = 28  # Plain Finder window titlebar (toolbar/sidebar hidden)
WINDOW_POS_X = 220
WINDOW_POS_Y = 300

ICON_SIZE = 128
TEXT_SIZE = 13
GRID_SPACING = 100
APP_ICON_X = 185
APPS_ICON_X = 475
ICON_Y = 162

MAC_EPOCH_DELTA = 2082844800  # Seconds between 1904-01-01 and 1970-01-01
K_HAS_CUSTOM_ICON = 0x0400


# ---------------------------------------------------------------------------
# Subprocess & macOS xattr helpers
# ---------------------------------------------------------------------------

def run(
    cmd: list[str],
    *,
    verbose: bool = False,
    capture: bool = False,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    if verbose:
        print("+", " ".join(cmd), file=sys.stderr)
    res = subprocess.run(
        cmd,
        text=True,
        stdout=subprocess.PIPE if (capture or not verbose) else None,
        stderr=subprocess.PIPE if (capture or not verbose) else None,
    )
    if check and res.returncode != 0:
        msg = f"Command failed (exit {res.returncode}): {' '.join(cmd)}"
        if res.stdout:
            msg += f"\n--- stdout ---\n{res.stdout.strip()}"
        if res.stderr:
            msg += f"\n--- stderr ---\n{res.stderr.strip()}"
        raise RuntimeError(msg)
    return res


def _load_libc() -> ctypes.CDLL:
    libc_path = ctypes.util.find_library("c") or "/usr/lib/libSystem.B.dylib"
    libc = ctypes.CDLL(libc_path, use_errno=True)
    libc.getxattr.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_uint32,
        ctypes.c_int,
    ]
    libc.getxattr.restype = ctypes.c_ssize_t
    libc.setxattr.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_uint32,
        ctypes.c_int,
    ]
    libc.setxattr.restype = ctypes.c_int
    return libc


def set_custom_volume_icon_flag(mount_point: Path, *, verbose: bool = False) -> None:
    """Set the kHasCustomIcon bit on the mounted HFS+ volume root."""
    setfile = shutil.which("SetFile")
    if setfile:
        res = run([setfile, "-a", "C", str(mount_point)], verbose=verbose, capture=True, check=False)
        if res.returncode == 0:
            return

    # Fallback (or direct FinderInfo manipulation): set bit 0x0400 at offset 8
    # in the 32-byte com.apple.FinderInfo extended attribute.
    libc = _load_libc()
    path_b = os.fsencode(str(mount_point))
    attr_b = b"com.apple.FinderInfo"
    buf = ctypes.create_string_buffer(32)
    n = libc.getxattr(path_b, attr_b, buf, 32, 0, 0)
    raw = bytearray(buf.raw if n == 32 else b"\x00" * 32)
    flags = struct.unpack(">H", raw[8:10])[0]
    flags |= K_HAS_CUSTOM_ICON
    raw[8:10] = struct.pack(">H", flags)
    rc = libc.setxattr(path_b, attr_b, bytes(raw), 32, 0, 0)
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"Failed to set com.apple.FinderInfo on {mount_point}: {os.strerror(err)}")


def hide_path(path: Path, *, verbose: bool = False) -> None:
    """Mark a path hidden using chflags (best-effort) so Finder never shows it."""
    chflags = shutil.which("chflags")
    if chflags:
        run([chflags, "hidden", str(path)], verbose=verbose, capture=True, check=False)


def hide_extension(path: Path, *, verbose: bool = False) -> None:
    """Hide the .app extension in Finder so the label reads cleanly as the app name."""
    setfile = shutil.which("SetFile")
    if setfile:
        run([setfile, "-a", "E", str(path)], verbose=verbose, capture=True, check=False)


# ---------------------------------------------------------------------------
# macOS HFS+ Alias Manager v2 Builder (for icvp backgroundImageAlias)
# ---------------------------------------------------------------------------

def _to_mac_timestamp(unix_ts: float) -> int:
    val = int(round(unix_ts)) + MAC_EPOCH_DELTA
    return max(0, min(0xFFFFFFFF, val))


def _pascal_bytes(text: str, total_size: int) -> bytes:
    max_chars = total_size - 1
    encoded = text.encode("mac_roman", errors="replace")[:max_chars]
    return bytes([len(encoded)]) + encoded + b"\x00" * (max_chars - len(encoded))


def _alias_tag(tag: int, payload: bytes) -> bytes:
    pad = b"\x00" if (len(payload) % 2 == 1) else b""
    return struct.pack(">hH", tag, len(payload)) + payload + pad


def build_hfs_alias_v2(
    *,
    volume_name: str,
    mount_point: Path,
    target_path: Path,
) -> bytes:
    """Build a spec-compliant macOS Alias Manager v2 record for a file on HFS+.

    Uses the real HFS+ CNIDs (st_ino) and timestamps from the mounted RW volume,
    while recording the canonical /Volumes/<volume_name> mount path so the alias
    resolves cleanly regardless of what temporary mountpoint built the DMG.
    """
    vol_st = os.stat(mount_point)
    target_st = os.stat(target_path)
    parent_path = target_path.parent
    parent_st = os.stat(parent_path)

    rel_path = target_path.relative_to(mount_point)
    rel_parts = list(rel_path.parts)
    if not rel_parts:
        raise ValueError(f"Target path {target_path} must be inside {mount_point}")

    filename = rel_parts[-1]
    parent_name = rel_parts[-2] if len(rel_parts) >= 2 else volume_name

    # Collect CNIDs of ancestor folders from parent up to (excluding) volume root.
    cnid_path: list[int] = []
    cur = parent_path
    while cur != mount_point and cur != cur.parent:
        cnid_path.append(os.stat(cur).st_ino)
        cur = cur.parent

    vol_created = _to_mac_timestamp(getattr(vol_st, "st_birthtime", vol_st.st_mtime))
    target_created = _to_mac_timestamp(getattr(target_st, "st_birthtime", target_st.st_mtime))
    kind = 1 if stat.S_ISDIR(target_st.st_mode) else 0

    # Tagged variable-length extra data
    tags: list[bytes] = []
    # Tag 0: Carbon parent folder name
    tags.append(_alias_tag(0, parent_name.encode("utf-8")))
    # Tag 1: CNID path (uint32 BE per folder)
    if cnid_path:
        tags.append(_alias_tag(1, b"".join(struct.pack(">I", c) for c in cnid_path)))
    # Tag 2: Carbon colon-delimited path ("VolName:.background:background.tiff")
    carbon_path = ":".join([volume_name, *rel_parts])
    tags.append(_alias_tag(2, carbon_path.encode("utf-8")))
    # Tag 14: Unicode filename (uint16 char count + UTF-16BE)
    fname_u16 = filename.encode("utf-16be")
    tags.append(_alias_tag(14, struct.pack(">H", len(fname_u16) // 2) + fname_u16))
    # Tag 15: Unicode volume name (uint16 char count + UTF-16BE)
    vname_u16 = volume_name.encode("utf-16be")
    tags.append(_alias_tag(15, struct.pack(">H", len(vname_u16) // 2) + vname_u16))
    # Tag 18: POSIX path relative to volume root (no leading slash)
    posix_rel = "/".join(rel_parts)
    tags.append(_alias_tag(18, posix_rel.encode("utf-8")))
    # Tag 19: Canonical volume mount point
    tags.append(_alias_tag(19, f"/Volumes/{volume_name}".encode("utf-8")))
    # Tag -1: End marker
    tags.append(struct.pack(">hH", -1, 0))

    extra = b"".join(tags)
    total_size = 150 + len(extra)
    if total_size > 0xFFFF:
        raise ValueError(f"Alias v2 record too large ({total_size} bytes)")

    header = b"".join([
        b"\x00\x00\x00\x00",                       # user_type (4)
        struct.pack(">H", total_size),             # record_size (2)
        struct.pack(">H", 2),                      # version = 2 (2)
        struct.pack(">H", kind),                   # kind: 0 = file, 1 = dir (2)
        _pascal_bytes(volume_name, 28),            # volume name Pascal string (28)
        struct.pack(">I", vol_created),            # volume creation date (4)
        b"H+",                                     # HFS+ filesystem signature (2)
        struct.pack(">H", 5),                      # disk type: 5 = ejectable/other (2)
        struct.pack(">I", parent_st.st_ino),       # parent directory CNID (4)
        _pascal_bytes(filename, 64),               # target filename Pascal string (64)
        struct.pack(">I", target_st.st_ino),       # target file CNID (4)
        struct.pack(">I", target_created),         # target creation date (4)
        b"\x00\x00\x00\x00",                       # file type code (4)
        b"\x00\x00\x00\x00",                       # creator code (4)
        struct.pack(">hh", -1, -1),                # nlvl_from, nlvl_to (4)
        struct.pack(">I", 0x00000D02),             # volume attributes (4)
        struct.pack(">H", 0),                      # volume fsid (2)
        b"\x00" * 10,                              # reserved (10)
    ])
    assert len(header) == 150
    return header + extra


# ---------------------------------------------------------------------------
# Pure-Python .DS_Store Writer (Apple Bud1 Buddy Allocator + DSDB B-Tree)
# ---------------------------------------------------------------------------

class _BuddyAllocator:
    """Exact partition buddy allocator over [0, 2^31) with [0, 32) header reserved."""

    def __init__(self) -> None:
        self.free: list[list[int]] = [[] for _ in range(32)]
        # [0x00, 0x20) is reserved for the Bud1 header; partition [0x20, 2^31)
        for k in range(5, 31):
            self.free[k].append(1 << k)
        self.blocks: list[tuple[int, int]] = []  # (addr, exponent k)

    def allocate(self, min_size: int) -> tuple[int, int, int]:
        k = max(5, (max(1, min_size) - 1).bit_length())
        j = k
        while j < 31 and not self.free[j]:
            j += 1
        if j >= 31:
            raise MemoryError(f"Buddy allocator exhausted for block size 2^{k}")

        self.free[j].sort()
        addr = self.free[j].pop(0)
        while j > k:
            j -= 1
            buddy = addr + (1 << j)
            self.free[j].append(buddy)
            self.free[j].sort()

        block_id = len(self.blocks)
        self.blocks.append((addr, k))
        return block_id, addr, 1 << k


def _encode_ds_record(filename: str, code: bytes, dtype: bytes, value: Any) -> bytes:
    if len(code) != 4 or len(dtype) != 4:
        raise ValueError(f"Record code/type must be 4 bytes: {code!r}/{dtype!r}")
    fname_u16 = filename.encode("utf-16be")
    out = bytearray()
    out += struct.pack(">I", len(fname_u16) // 2)
    out += fname_u16
    out += code
    out += dtype

    if dtype in (b"long", b"shor"):
        out += struct.pack(">I", int(value))
    elif dtype == b"bool":
        out += struct.pack(">B", 1 if value else 0)
    elif dtype == b"type":
        if not isinstance(value, (bytes, bytearray)) or len(value) != 4:
            raise ValueError(f"type value must be 4 bytes, got {value!r}")
        out += bytes(value)
    elif dtype == b"blob":
        raw = bytes(value)
        out += struct.pack(">I", len(raw))
        out += raw
    elif dtype == b"ustr":
        u16 = str(value).encode("utf-16be")
        out += struct.pack(">I", len(u16) // 2)
        out += u16
    elif dtype in (b"dutc", b"comp"):
        out += struct.pack(">Q", int(value))
    else:
        raise ValueError(f"Unsupported .DS_Store record dtype: {dtype!r}")

    return bytes(out)


def build_ds_store(records: list[tuple[str, bytes, bytes, Any]]) -> bytes:
    """Serialize a valid macOS .DS_Store file containing a single-leaf DSDB B-tree."""
    # Finder sorts DSDB records by case-insensitive filename, then 4-byte code.
    sorted_records = sorted(records, key=lambda r: (r[0].lower(), r[1]))
    encoded_records = [
        _encode_ds_record(fname, code, dtype, val)
        for fname, code, dtype, val in sorted_records
    ]

    leaf_payload = struct.pack(">II", 0, len(encoded_records)) + b"".join(encoded_records)
    # Page size >= 4096 bytes; grow to next power of 2 if ever needed.
    leaf_block_size = max(4096, 1 << (len(leaf_payload) - 1).bit_length())
    leaf_data = leaf_payload.ljust(leaf_block_size, b"\x00")

    alloc = _BuddyAllocator()
    # Block 0: root allocator metadata (2048 bytes)
    root_id, root_addr, root_size = alloc.allocate(2048)
    assert root_id == 0
    # Block 1: DSDB B-tree superblock (32 bytes)
    dsdb_id, dsdb_addr, dsdb_size = alloc.allocate(32)
    assert dsdb_id == 1
    # Block 2: B-tree root/leaf node
    leaf_id, leaf_addr, actual_leaf_size = alloc.allocate(leaf_block_size)
    assert leaf_id == 2 and actual_leaf_size == leaf_block_size

    # Serialize DSDB superblock: root_node, levels (0=leaf), num_records, num_nodes, page_size
    dsdb_data = struct.pack(
        ">IIIII",
        leaf_id,
        0,
        len(encoded_records),
        1,
        leaf_block_size,
    ).ljust(dsdb_size, b"\x00")

    # Serialize root allocator block: offsets table (padded to 256), TOC, 32 free lists
    root_buf = bytearray()
    num_offsets = len(alloc.blocks)
    root_buf += struct.pack(">II", num_offsets, 0)
    for addr, k in alloc.blocks:
        root_buf += struct.pack(">I", addr | k)
    padded_entries = ((num_offsets + 255) // 256) * 256
    root_buf += b"\x00" * ((padded_entries - num_offsets) * 4)

    # TOC: single entry "DSDB" -> block 1
    toc_name = b"DSDB"
    root_buf += struct.pack(">I", 1)
    root_buf += struct.pack(">B", len(toc_name)) + toc_name + struct.pack(">I", dsdb_id)

    # 32 buddy free lists
    for k in range(32):
        addrs = sorted(alloc.free[k])
        root_buf += struct.pack(">I", len(addrs))
        for a in addrs:
            root_buf += struct.pack(">I", a)

    if len(root_buf) > root_size:
        raise RuntimeError(f"Root allocator block overflow: {len(root_buf)} > {root_size}")
    root_data = bytes(root_buf).ljust(root_size, b"\x00")

    # Assemble file image (all Bud1 offsets are relative to byte offset 4)
    end_bud_offset = max(addr + (1 << k) for addr, k in alloc.blocks)
    image = bytearray(4 + end_bud_offset)
    image[0:36] = struct.pack(
        ">I4sIII16s",
        1,
        b"Bud1",
        root_addr,
        root_size,
        root_addr,
        b"\x00" * 16,
    )
    image[4 + root_addr : 4 + root_addr + root_size] = root_data
    image[4 + dsdb_addr : 4 + dsdb_addr + dsdb_size] = dsdb_data
    image[4 + leaf_addr : 4 + leaf_addr + leaf_block_size] = leaf_data
    return bytes(image)


def write_dmg_ds_store(
    *,
    mount_point: Path,
    volume_name: str,
    app_name: str,
    bg_path: Path,
) -> Path:
    """Generate and write a deterministic .DS_Store for the DMG root folder."""
    alias_bytes = build_hfs_alias_v2(
        volume_name=volume_name,
        mount_point=mount_point,
        target_path=bg_path,
    )

    outer_height = WINDOW_HEIGHT + WINDOW_TITLEBAR_HEIGHT
    bwsp_dict = {
        "ContainerShowSidebar": False,
        "ShowPathbar": False,
        "ShowSidebar": False,
        "ShowStatusBar": False,
        "ShowTabView": False,
        "ShowToolbar": False,
        "WindowBounds": f"{{{{{WINDOW_POS_X}, {WINDOW_POS_Y}}}, {{{WINDOW_WIDTH}, {outer_height}}}}}",
    }
    icvp_dict = {
        "viewOptionsVersion": 1,
        "backgroundType": 2,
        "backgroundColorRed": 0.9843137255,
        "backgroundColorGreen": 0.9843137255,
        "backgroundColorBlue": 0.9921568627,
        "backgroundImageAlias": alias_bytes,
        "gridOffsetX": 0.0,
        "gridOffsetY": 0.0,
        "gridSpacing": float(GRID_SPACING),
        "iconSize": float(ICON_SIZE),
        "textSize": float(TEXT_SIZE),
        "scrollPositionX": 0.0,
        "scrollPositionY": 0.0,
        "labelOnBottom": True,
        "showIconPreview": True,
        "showItemInfo": False,
        "arrangeBy": "none",
    }

    bwsp_blob = plistlib.dumps(bwsp_dict, fmt=plistlib.FMT_BINARY)
    icvp_blob = plistlib.dumps(icvp_dict, fmt=plistlib.FMT_BINARY)

    # Legacy Finder window info (top, left, bottom, right, view, flags)
    fwi0_blob = struct.pack(
        ">hhhh4sHH",
        WINDOW_POS_Y,
        WINDOW_POS_X,
        WINDOW_POS_Y + outer_height,
        WINDOW_POS_X + WINDOW_WIDTH,
        b"icnv",
        0,
        0,
    )

    def iloc_blob(x: int, y: int) -> bytes:
        return struct.pack(">II4sHH", x, y, b"\xff\xff\xff\xff", 0xFFFF, 0)

    records: list[tuple[str, bytes, bytes, Any]] = [
        (".", b"bwsp", b"blob", bwsp_blob),
        (".", b"fwi0", b"blob", fwi0_blob),
        (".", b"fwsw", b"long", 0),
        (".", b"icvp", b"blob", icvp_blob),
        (".", b"vSrn", b"long", 1),
        (".", b"vstl", b"type", b"icnv"),
        (app_name, b"Iloc", b"blob", iloc_blob(APP_ICON_X, ICON_Y)),
        ("Applications", b"Iloc", b"blob", iloc_blob(APPS_ICON_X, ICON_Y)),
    ]

    ds_store_path = mount_point / ".DS_Store"
    ds_store_path.write_bytes(build_ds_store(records))
    return ds_store_path


# ---------------------------------------------------------------------------
# DMG Build Pipeline
# ---------------------------------------------------------------------------

def measure_dir_mib(path: Path) -> int:
    res = run(["du", "-sk", str(path)], capture=True)
    kib = int(res.stdout.strip().split()[0])
    return max(1, math.ceil(kib / 1024.0))


def detach_volume(target: str, *, verbose: bool = False) -> None:
    """Reliably detach a mounted DMG, handling brief Spotlight/mds locks."""
    os.sync()
    delays = [0.4, 0.8, 1.5, 2.5, 3.5]
    for attempt, delay in enumerate(delays, start=1):
        res = run(["hdiutil", "detach", target], verbose=verbose, capture=True, check=False)
        if res.returncode == 0:
            return
        if verbose:
            print(f"Detach attempt {attempt} busy, retrying in {delay}s...", file=sys.stderr)
        time.sleep(delay)
    # Final fallback with -force
    run(["hdiutil", "detach", "-force", target], verbose=verbose, capture=True, check=True)


def render_assets(
    *,
    renderer_script: Path,
    app_path: Path,
    volume_name: str,
    work_dir: Path,
    verbose: bool = False,
) -> tuple[Path, Path]:
    """Render HiDPI background.tiff (@1x + @2x) and multi-size .VolumeIcon.icns."""
    bg_1x = work_dir / "background@1x.png"
    bg_2x = work_dir / "background@2x.png"
    bg_tiff = work_dir / "background.tiff"
    iconset_dir = work_dir / "VolumeIcon.iconset"
    volume_icns = work_dir / "VolumeIcon.icns"

    run(
        [
            "swift",
            str(renderer_script),
            "background",
            "--output-1x",
            str(bg_1x),
            "--output-2x",
            str(bg_2x),
            "--width",
            str(WINDOW_WIDTH),
            "--height",
            str(WINDOW_HEIGHT),
            "--left-x",
            str(APP_ICON_X),
            "--right-x",
            str(APPS_ICON_X),
            "--icon-y",
            str(ICON_Y),
            "--title",
            volume_name,
            "--subtitle",
            "Drag to Applications",
        ],
        verbose=verbose,
    )

    run(
        ["tiffutil", "-cathidpicheck", str(bg_1x), str(bg_2x), "-out", str(bg_tiff)],
        verbose=verbose,
    )

    run(
        [
            "swift",
            str(renderer_script),
            "icon",
            "--app",
            str(app_path),
            "--iconset",
            str(iconset_dir),
        ],
        verbose=verbose,
    )
    run(
        ["iconutil", "-c", "icns", str(iconset_dir), "-o", str(volume_icns)],
        verbose=verbose,
    )

    return bg_tiff, volume_icns


def build_dmg(
    *,
    app_path: Path,
    output_path: Path,
    volume_name: str,
    signing_identity: str | None = None,
    verbose: bool = False,
) -> None:
    app_path = app_path.resolve()
    output_path = output_path.resolve()

    if not app_path.is_dir() or app_path.suffix != ".app":
        raise ValueError(f"--app must be an existing .app bundle: {app_path}")

    script_dir = Path(__file__).resolve().parent
    source_dir = script_dir.parent
    renderer_script = script_dir / "dmg-assets" / "render-dmg-assets.swift"
    if not renderer_script.is_file():
        raise FileNotFoundError(f"Missing Swift asset renderer: {renderer_script}")

    # Resolve signing identity up front so local/SHA-1/CN errors fail fast.
    ident = (signing_identity or "").strip()
    cert_info: build_signing.CertificateInfo | None = None
    if ident and ident != "-":
        resolved = build_signing.resolve_certificate(source_dir, ident)
        if resolved.fingerprint != "-":
            cert_info = resolved

    output_path.parent.mkdir(parents=True, exist_ok=True)
    app_name = app_path.name

    app_mib = measure_dir_mib(app_path)
    # Generous headroom for HFS+ catalog, metadata, and bundle expansion;
    # UDZO compression eliminates unused space in the final DMG.
    rw_size_mib = app_mib + max(64, int(math.ceil(app_mib * 0.25)) + 64)

    work_dir = Path(tempfile.mkdtemp(prefix="vag-dmg-build-"))
    attached_dev: str | None = None
    mount_point = work_dir / "mnt"

    try:
        bg_tiff, volume_icns = render_assets(
            renderer_script=renderer_script,
            app_path=app_path,
            volume_name=volume_name,
            work_dir=work_dir,
            verbose=verbose,
        )

        rw_dmg = work_dir / "staging-rw.dmg"
        run(
            [
                "hdiutil",
                "create",
                "-fs",
                "HFS+",
                "-fsargs",
                "-c c=64,a=16,e=16",
                "-volname",
                volume_name,
                "-size",
                f"{rw_size_mib}m",
                "-type",
                "UDIF",
                "-ov",
                str(rw_dmg),
            ],
            verbose=verbose,
        )

        mount_point.mkdir(parents=True, exist_ok=True)
        attach_res = run(
            [
                "hdiutil",
                "attach",
                "-readwrite",
                "-noverify",
                "-noautoopen",
                "-nobrowse",
                "-plist",
                "-mountpoint",
                str(mount_point),
                str(rw_dmg),
            ],
            verbose=verbose,
            capture=True,
        )
        attach_plist = plistlib.loads(attach_res.stdout.encode("utf-8"))
        for ent in attach_plist.get("system-entities", []):
            if ent.get("mount-point"):
                attached_dev = ent.get("dev-entry")
                break
        if not attached_dev:
            attached_dev = str(mount_point)

        # Suppress FSEvents log clutter on the read-only release volume
        fsevents_dir = mount_point / ".fseventsd"
        fsevents_dir.mkdir(exist_ok=True)
        (fsevents_dir / "no_log").write_bytes(b"")
        hide_path(fsevents_dir, verbose=verbose)

        # Stage application bundle (preserving signatures, symlinks, xattrs)
        staged_app = mount_point / app_name
        run(["ditto", str(app_path), str(staged_app)], verbose=verbose)
        hide_extension(staged_app, verbose=verbose)

        # Stage /Applications drop-target symlink
        apps_link = mount_point / "Applications"
        os.symlink("/Applications", apps_link)

        # Stage hidden HiDPI background TIFF
        bg_dir = mount_point / ".background"
        bg_dir.mkdir(exist_ok=True)
        staged_bg = bg_dir / "background.tiff"
        shutil.copy2(bg_tiff, staged_bg)
        hide_path(bg_dir, verbose=verbose)
        hide_path(staged_bg, verbose=verbose)

        # Stage hidden custom volume icon & mark HFS+ volume kHasCustomIcon
        staged_vol_icon = mount_point / ".VolumeIcon.icns"
        shutil.copy2(volume_icns, staged_vol_icon)
        hide_path(staged_vol_icon, verbose=verbose)
        set_custom_volume_icon_flag(mount_point, verbose=verbose)

        # Write deterministic .DS_Store with real HFS+ CNIDs & v2 background alias
        ds_store_path = write_dmg_ds_store(
            mount_point=mount_point,
            volume_name=volume_name,
            app_name=app_name,
            bg_path=staged_bg,
        )
        hide_path(ds_store_path, verbose=verbose)

        # Remove any stray .Trashes created during staging
        trashes = mount_point / ".Trashes"
        if trashes.exists():
            shutil.rmtree(trashes, ignore_errors=True)

        # Detach RW volume before converting to compressed UDZO
        detach_volume(attached_dev, verbose=verbose)
        attached_dev = None

        # Convert to compressed read-only UDZO (always ends in .dmg to avoid hdiutil renaming)
        tmp_final_dmg = work_dir / "final.dmg"
        run(
            [
                "hdiutil",
                "convert",
                str(rw_dmg),
                "-format",
                "UDZO",
                "-imagekey",
                "zlib-level=9",
                "-ov",
                "-o",
                str(tmp_final_dmg),
            ],
            verbose=verbose,
        )

        # Verify integrity of the compressed DMG
        run(["hdiutil", "verify", str(tmp_final_dmg)], verbose=verbose)

        # Optional codesigning (skip when omitted, empty, or "-"; timestamp only for Apple-issued certs)
        if cert_info is not None:
            run(
                [
                    "codesign",
                    "--force",
                    "--sign",
                    cert_info.fingerprint,
                    "--timestamp" if cert_info.apple_kind else "--timestamp=none",
                    str(tmp_final_dmg),
                ],
                verbose=verbose,
            )

        # Atomically move into final destination
        if output_path.exists():
            output_path.unlink()
        shutil.move(str(tmp_final_dmg), str(output_path))
        size_mb = output_path.stat().st_size / (1024 * 1024)
        print(f"Created verified DMG: {output_path} ({size_mb:.1f} MiB)")

    finally:
        if attached_dev:
            try:
                detach_volume(attached_dev, verbose=verbose)
            except Exception as exc:  # pragma: no cover
                print(f"Warning: failed to detach {attached_dev}: {exc}", file=sys.stderr)
        shutil.rmtree(work_dir, ignore_errors=True)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build an Apple-aesthetic Retina drag-and-drop DMG installer for macOS."
    )
    parser.add_argument(
        "--app",
        required=True,
        help="Path to the .app bundle (e.g. '/Applications/ChimeraVM.app').",
    )
    parser.add_argument(
        "--output",
        required=True,
        help="Output .dmg file path.",
    )
    parser.add_argument(
        "--volume-name",
        default="ChimeraVM",
        help="Mounted HFS+ volume name and DMG header title (default: 'ChimeraVM').",
    )
    parser.add_argument(
        "--signing-identity",
        default="",
        help="Optional codesign identity ('local', cert CN, or 40-char SHA-1; skipped if omitted, empty, or '-').",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Print executed commands and verbose tool output.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        build_dmg(
            app_path=Path(args.app),
            output_path=Path(args.output),
            volume_name=args.volume_name,
            signing_identity=args.signing_identity,
            verbose=args.verbose,
        )
    except Exception as exc:
        print(f"build-dmg.py: error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
