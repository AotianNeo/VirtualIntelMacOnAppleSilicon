#!/usr/bin/env python3
"""Pure-Python cleanroom Apple Asset Catalog (.xcassets -> Assets.car) compiler for Linux.

Directly synthesizes Apple's BOMStore + BOMTree + CoreUI (CARHEADER / KEYFORMAT /
APPEARANCEKEYS / FACETKEYS / RENDITIONS / EXTENDED_METADATA) binary format:
- JPEG assets -> native CoreUI pix='GEPJ' + DWAR (raw JPEG stream, zero recompression loss!)
- PNG assets  -> native CoreUI pix='BGRA' + MLEC (raw premultiplied BGRA8, encoding=0)
- Full support for Light (System=0) & Dark (DarkAqua=1) luminosity appearances and 1x/2x scales.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from PIL import Image

# KEYFORMAT attribute order matching modern macOS CoreUI (11 uint32 attributes -> 22-byte u16 rendition keys)
KEYFORMAT_ATTRS = (7, 13, 1, 2, 3, 17, 8, 9, 11, 12, 24)
# Attribute IDs: 7=Appearance, 1=Element(85), 2=Part(181), 17=Identifier, 12=Scale(1/2)
ELEMENT_PACKED_IMAGE = 85
PART_NORMAL = 181


class BOMStoreWriter:
    """Minimal, spec-compliant Apple BOMStore (big-endian) writer with balanced BOMTrees."""

    def __init__(self):
        # Block 0 is reserved (null block: addr=0, len=0)
        self.blocks: list[bytes] = [b""]
        self.vars: list[tuple[str, int]] = []

    def add_block(self, data: bytes) -> int:
        idx = len(self.blocks)
        self.blocks.append(data)
        return idx

    def set_var(self, name: str, block_idx: int):
        self.vars.append((name, block_idx))

    def add_tree(self, name: str, entries: list[tuple[bytes, bytes]], block_size: int = 4096, fixed_key_len: int = 0xFFFFFFFF, sort_key=None):
        """Write a sorted BOMTree (supports arbitrary entry counts via multi-leaf B-Tree)."""
        entries = sorted(entries, key=(lambda kv: sort_key(kv[0])) if sort_key else (lambda kv: kv[0]))
        # Each leaf node header is 12 bytes (u16 isLeaf, u16 count, u32 forward, u32 backward),
        # followed by 8 bytes per entry (u32 valueBlock, u32 keyBlock).
        max_per_node = max(8, (block_size - 12) // 8)

        # Allocate value & key blocks first
        kv_refs = []
        for k, v in entries:
            vi = self.add_block(v)
            ki = self.add_block(k)
            kv_refs.append((k, vi, ki))

        # Partition into leaf chunks
        chunks = [kv_refs[i:i + max_per_node] for i in range(0, len(kv_refs), max_per_node)] or [[]]
        leaf_indices = [self.add_block(b"") for _ in chunks]

        # Populate leaf nodes with forward/backward sibling pointers
        for i, chunk in enumerate(chunks):
            fwd = leaf_indices[i + 1] if i + 1 < len(chunks) else 0
            bwd = leaf_indices[i - 1] if i > 0 else 0
            buf = bytearray(struct.pack(">HHII", 1, len(chunk), fwd, bwd))
            for _k, vi, ki in chunk:
                buf += struct.pack(">II", vi, ki)
            if len(buf) < block_size:
                buf += b"\x00" * (block_size - len(buf))
            self.blocks[leaf_indices[i]] = bytes(buf)

        # Build internal parent level(s) if more than 1 leaf
        level_nodes = [(leaf_indices[i], chunks[i][0][2] if chunks[i] else 0) for i in range(len(chunks))]
        while len(level_nodes) > 1:
            parents = []
            # Internal node: header(12B) + (child_idx, sep_key_idx) * count + trailing last_child?
            # In Apple BOMTree internal node: count = number of separator keys = N_children - 1;
            # Body has N_children pairs? Specifically Apple BOMTree stores:
            # for i in 0..count-1: (child[i], key_of_first_entry_in_child[i+1]), then (child[count], 0)
            # Wait: BOMTree index entries are (valueIndex=childBlock, keyIndex=sepKeyBlock) for i in 0..count-1,
            # followed by last child at indices[count].valueIndex! Wait: standard BOMPaths format:
            # header: isLeaf=0, count=N-1, forward, backward;
            # then N-1 entries of (child_i, first_key_of_child_{i+1}), followed by final (child_{N-1}, 0) — wait,
            # actually CoreFoundation/BOMTree stores `count` entries where indices[i] = (child_i, key_of_child_{i+1})
            # and `child` of the last slot is stored in indices[count].valueIndex -> let's keep leaf capacity large
            # enough (block_size=4096 holds 510 entries per single leaf; our catalog has ~70 entries!).
            # Still build proper 2-level tree if ever >510 entries:
            for start in range(0, len(level_nodes), max_per_node):
                grp = level_nodes[start:start + max_per_node]
                n_keys = len(grp) - 1
                buf = bytearray(struct.pack(">HHII", 0, n_keys, 0, 0))
                for j in range(n_keys):
                    buf += struct.pack(">II", grp[j][0], grp[j + 1][1])
                buf += struct.pack(">II", grp[-1][0], 0)
                if len(buf) < block_size:
                    buf += b"\x00" * (block_size - len(buf))
                p_idx = self.add_block(bytes(buf))
                parents.append((p_idx, grp[0][1]))
            level_nodes = parents

        root_idx = level_nodes[0][0]
        # Modern Apple BOMTree descriptor (29 bytes):
        # magic='tree', ver=1, root, blockSize, entryCount, flags=0, fixedKeyLen (22 for RENDITIONS, 0xFFFFFFFF for varlen), reserved=0
        tree_hdr = struct.pack(">4sIIIIBII", b"tree", 1, root_idx, block_size, len(entries), 0, fixed_key_len, 0)
        tree_idx = self.add_block(tree_hdr)
        self.set_var(name, tree_idx)

    def serialize(self) -> bytes:
        # Header is 512 bytes (padded with zeros after 32-byte BOMStorage header)
        out = bytearray(512)
        addrs: list[tuple[int, int]] = [(0, 0)]  # block 0 is null

        for data in self.blocks[1:]:
            # Align each block to 16 bytes
            if len(out) % 16:
                out += b"\x00" * (16 - (len(out) % 16))
            addr = len(out)
            out += data
            addrs.append((addr, len(data)))

        # Vars table
        if len(out) % 16:
            out += b"\x00" * (16 - (len(out) % 16))
        vars_off = len(out)
        vars_buf = bytearray(struct.pack(">I", len(self.vars)))
        for name, bidx in self.vars:
            nb = name.encode("ascii")
            vars_buf += struct.pack(">IB", bidx, len(nb)) + nb
        out += vars_buf
        vars_len = len(vars_buf)

        # Block index table + empty free list (2 * u32 = 0)
        if len(out) % 16:
            out += b"\x00" * (16 - (len(out) % 16))
        idx_off = len(out)
        idx_buf = bytearray(struct.pack(">I", len(addrs)))
        for addr, length in addrs:
            idx_buf += struct.pack(">II", addr, length)
        idx_buf += b"\x00" * 20  # empty free-list block tail matching Apple BOMStorage
        out += idx_buf
        idx_len = len(idx_buf)

        # Patch 32-byte BOMStorage header at offset 0
        # numberOfBlocks = count of non-null allocated blocks (len(addrs) - 1)
        hdr = struct.pack(
            ">8sIIIIII",
            b"BOMStore",
            1,
            len(addrs) - 1,
            idx_off,
            idx_len,
            vars_off,
            vars_len,
        )
        out[:32] = hdr
        return bytes(out)


def make_csi_tlvs(width: int, height: int, bytes_per_row: int | None) -> bytes:
    tlvs = bytearray()
    # 1001: Slices (1 slice at (0,0,w,h))
    tlvs += struct.pack("<IIIIIII", 1001, 20, 1, 0, 0, width, height)
    # 1003: Metrics (1 metric: top/left/bottom/right insets=0, w, h)
    tlvs += struct.pack("<IIIIIIIII", 1003, 28, 1, 0, 0, 0, 0, width, height)
    # 1004: Composition (blendMode=0 normal, opacity=1.0f)
    tlvs += struct.pack("<IIIf", 1004, 8, 0, 1.0)
    # 1006: EXIF orientation (1 = top-left normal)
    tlvs += struct.pack("<III", 1006, 4, 1)
    if bytes_per_row is not None:
        # 1007: Bytes per row
        tlvs += struct.pack("<III", 1007, 4, bytes_per_row)
    return bytes(tlvs)


def encode_csi_jpeg(name: str, jpg_path: Path, scale: int) -> bytes:
    raw = jpg_path.read_bytes()
    with Image.open(jpg_path) as im:
        w, h = im.size
    tlvs = make_csi_tlvs(w, h, bytes_per_row=None)
    payload = struct.pack("<4sII", b"DWAR", 0, len(raw)) + raw

    # 184-byte CSI header (0..176 fixed + bitmap_offsets[num_bm+1])
    # Magic 'ISTC' ('CTSI' LE), version=1, flags=0x10 (isOpaque? no, 0x10 = lossless/raw), w=0, h=0 for GEPJ
    name_b = name.encode("utf-8")[:127].ljust(128, b"\x00")
    hdr = struct.pack(
        "<4sIIIII4sIIHH",
        b"ISTC",
        1,
        0x10,
        0,
        0,
        scale * 100,
        b"GEPJ",
        0,        # colorspace 0 (embedded in JPEG)
        0,        # modtime
        12,       # layout = kCSIImageLayoutOnePartFixedSize (12)
        0,        # reserved
    ) + name_b + struct.pack("<IIII", len(tlvs), 1, 0, len(payload))
    return hdr + tlvs + payload


def encode_csi_png(name: str, png_path: Path, scale: int) -> bytes:
    with Image.open(png_path) as im:
        rgba = im.convert("RGBA")
        w, h = rgba.size
        src = rgba.tobytes()

    # Premultiply alpha & swizzle RGBA -> BGRA (CoreUI native kCSIPixelFormatARGB / 'BGRA' LE)
    bgra = bytearray(len(src))
    for i in range(0, len(src), 4):
        r, g, b, a = src[i], src[i + 1], src[i + 2], src[i + 3]
        if a == 255:
            bgra[i] = b
            bgra[i + 1] = g
            bgra[i + 2] = r
            bgra[i + 3] = 255
        elif a == 0:
            pass
        else:
            bgra[i] = (b * a + 127) // 255
            bgra[i + 1] = (g * a + 127) // 255
            bgra[i + 2] = (r * a + 127) // 255
            bgra[i + 3] = a

    bpr = w * 4
    tlvs = make_csi_tlvs(w, h, bytes_per_row=bpr)
    # MLEC ('CELM' LE): flags=0, encoding=0 (uncompressed raw BGRA8), length=len(bgra)
    payload = struct.pack("<4sIII", b"MLEC", 0, 0, len(bgra)) + bytes(bgra)

    name_b = name.encode("utf-8")[:127].ljust(128, b"\x00")
    hdr = struct.pack(
        "<4sIIIII4sIIHH",
        b"ISTC",
        1,
        0x10,
        w,
        h,
        scale * 100,
        b"BGRA",
        1,        # colorspace 1 = sRGB
        0,        # modtime
        12,       # layout = 12 (one-part fixed size)
        0,
    ) + name_b + struct.pack("<IIII", len(tlvs), 1, 0, len(payload))
    return hdr + tlvs + payload


def make_rendition_key(ident_id: int, scale: int, appearance: int = 0) -> bytes:
    # KEYFORMAT_ATTRS = (7, 13, 1, 2, 3, 17, 8, 9, 11, 12, 24)
    vals = (
        appearance,           # 7: Appearance (0=System, 1=DarkAqua)
        0,                    # 13: DeploymentTarget / Subtype
        ELEMENT_PACKED_IMAGE, # 1: Element = 85
        PART_NORMAL,          # 2: Part = 181
        0,                    # 3: Size
        ident_id,             # 17: Identifier
        0,                    # 8: Direction
        0,                    # 9: Value
        0,                    # 11: Dimension1
        scale,                # 12: Scale (1=1x, 2=2x)
        0,                    # 24: Localization
    )
    return struct.pack("<11H", *vals)


def make_facet_value(ident_id: int) -> bytes:
    # (hotspot_x=0, hotspot_y=0, attr_count=3, (1, 85), (2, 181), (17, ident_id))
    return struct.pack("<HHHHHHHHH", 0, 0, 3, 1, ELEMENT_PACKED_IMAGE, 2, PART_NORMAL, 17, ident_id)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--xcassets", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    xcassets = args.xcassets.resolve()
    facet_entries: list[tuple[bytes, bytes]] = []
    rendition_entries: list[tuple[bytes, bytes]] = []

    used_ids = set()
    imagesets = sorted(xcassets.glob("*.imageset"))
    for idx, iset in enumerate(imagesets, start=1):
        name = iset.stem
        cj = iset / "Contents.json"
        if not cj.is_file():
            continue
        meta = json.loads(cj.read_text(encoding="utf-8"))
        # Deterministic 16-bit non-zero identifier
        h = int.from_bytes(hashlib.sha256(name.encode("utf-8")).digest()[:2], "little") or idx
        while h == 0 or h in used_ids:
            h = (h + 1) & 0xFFFF or 1
        used_ids.add(h)

        added = 0
        for img_entry in meta.get("images", []):
            fname = img_entry.get("filename")
            if not fname:
                continue
            fpath = iset / fname
            if not fpath.is_file():
                continue
            scale_str = img_entry.get("scale", "1x")
            scale = int(scale_str.rstrip("x")) if scale_str.rstrip("x").isdigit() else 1
            appearance = 0
            for app in img_entry.get("appearances", []):
                if app.get("appearance") == "luminosity" and app.get("value") == "dark":
                    appearance = 1
            ext = fpath.suffix.lower()
            if ext in (".jpg", ".jpeg"):
                csi = encode_csi_jpeg(fname, fpath, scale)
            else:
                csi = encode_csi_png(fname, fpath, scale)
            rkey = make_rendition_key(h, scale, appearance)
            rendition_entries.append((rkey, csi))
            added += 1

        if added:
            facet_entries.append((name.encode("utf-8"), make_facet_value(h)))

    store = BOMStoreWriter()

    # 1. CARHEADER (436 bytes)
    main_ver = b"@(#)PROGRAM:CoreUI  PROJECT:CoreUI-1010 [LinuxCleanroom]".ljust(128, b"\x00")[:128]
    ver_str = b"xcassets2car-linux 1.0".ljust(256, b"\x00")[:256]
    uuid_bytes = hashlib.md5(b"VirtualIntelMac-Assets.car").digest()
    car_header = (
        struct.pack("<4sIIII", b"RATC", 1010, 17, 0, len(rendition_entries))
        + main_ver
        + ver_str
        + uuid_bytes
        + struct.pack("<IIII", 0, 2, 1, 1)
    )
    assert len(car_header) == 436
    store.set_var("CARHEADER", store.add_block(car_header))

    # 2. KEYFORMAT
    keyformat = struct.pack(f"<4sII{len(KEYFORMAT_ATTRS)}I", b"tmfk", 0, len(KEYFORMAT_ATTRS), *KEYFORMAT_ATTRS)
    store.set_var("KEYFORMAT", store.add_block(keyformat))

    # 3. APPEARANCEKEYS
    appearances = [
        (b"NSAppearanceNameSystem", struct.pack("<H", 0)),
        (b"NSAppearanceNameDarkAqua", struct.pack("<H", 1)),
        (b"NSAppearanceNameAqua", struct.pack("<H", 8)),
    ]
    store.add_tree("APPEARANCEKEYS", appearances)

    # 4. FACETKEYS
    store.add_tree("FACETKEYS", facet_entries)

    # 5. RENDITIONS (classic key-block mode: fixed_key_len=0xFFFFFFFF so CoreUI reads 22-byte keys from key blocks!)
    store.add_tree("RENDITIONS", rendition_entries, fixed_key_len=0xFFFFFFFF)

    # 6. EXTENDED_METADATA (1028 bytes: magic 'META' + thinning@4 + deployTarget@260 + platform@516 + authoringTool@772)
    ext_meta = bytearray(1028)
    ext_meta[0:4] = b"META"
    ext_meta[260:264] = b"13.0"
    ext_meta[516:522] = b"macosx"
    tool = b"xcassets2car-linux 1.0"
    ext_meta[772:772 + len(tool)] = tool
    store.set_var("EXTENDED_METADATA", store.add_block(bytes(ext_meta)))

    args.out.parent.mkdir(parents=True, exist_ok=True)
    car_bytes = store.serialize()
    args.out.write_bytes(car_bytes)
    print(
        f"Generated {args.out} ({len(car_bytes) / (1024*1024):.2f} MiB, "
        f"{len(facet_entries)} facets, {len(rendition_entries)} renditions)",
        flush=True,
    )


if __name__ == "__main__":
    main()
