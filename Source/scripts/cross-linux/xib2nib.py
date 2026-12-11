#!/usr/bin/env python3
"""Pure-Python cleanroom Apple MainMenu.xib -> MainMenu.nib (NIBArchive v1.10) compiler for Linux.

Directly synthesizes Apple's native NIBArchive binary format (50-byte header + varint-encoded
Objects / Keys / Values / ClassNames sections) compatible with macOS AppKit NSNib.
"""
import argparse
from pathlib import Path
import struct
import xml.etree.ElementTree as ET

# AppKit NSEventModifierFlags bitmasks
MOD_SHIFT   = 1 << 17  # 0x020000
MOD_CONTROL = 1 << 18  # 0x040000
MOD_OPTION  = 1 << 19  # 0x080000
MOD_COMMAND = 1 << 20  # 0x100000

SYSTEM_MENU_NAMES = {
    "main": "_NSMainMenu",
    "apple": "_NSAppleMenu",
    "services": "_NSServicesMenu",
    "window": "_NSWindowsMenu",
    "help": "_NSHelpMenu",
    "font": "_NSFontMenu",
    "recentDocuments": "_NSRecentDocumentsMenu",
}


def encode_varint(n: int) -> bytes:
    """Apple NIBArchive 7-bit little-endian varint (MSB=1 marks LAST byte!)."""
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n == 0:
            out.append(b | 0x80)
            break
        out.append(b)
    return bytes(out)


class NIBArchiveBuilder:
    """Low-level Apple NIBArchive v(1,10) binary writer."""

    def __init__(self):
        self.classes: list[tuple[str, list[int]]] = []
        self.class_map: dict[str, int] = {}
        self.keys: list[str] = []
        self.key_map: dict[str, int] = {}
        # Each object: [class_idx, list of (key_idx, vtype, raw_payload)]
        self.objects: list[list] = []

    def intern_class(self, name: str, extras: list[int] | None = None) -> int:
        if name not in self.class_map:
            self.class_map[name] = len(self.classes)
            self.classes.append((name, extras or []))
        return self.class_map[name]

    def intern_key(self, key: str) -> int:
        if key not in self.key_map:
            self.key_map[key] = len(self.keys)
            self.keys.append(key)
        return self.key_map[key]

    def new_obj(self, class_name: str, extras: list[int] | None = None) -> int:
        ci = self.intern_class(class_name, extras)
        idx = len(self.objects)
        self.objects.append([ci, []])
        return idx

    def _add(self, obj_idx: int, key: str, vtype: int, payload: bytes):
        ki = self.intern_key(key)
        self.objects[obj_idx][1].append((ki, vtype, payload))

    def add_int(self, obj_idx: int, key: str, val: int):
        if 0 <= val <= 0x7F:
            self._add(obj_idx, key, 0, struct.pack("<B", val))
        elif 0 <= val <= 0x7FFF:
            self._add(obj_idx, key, 1, struct.pack("<H", val))
        elif -0x80000000 <= val <= 0x7FFFFFFF:
            self._add(obj_idx, key, 2, struct.pack("<i", val))
        else:
            self._add(obj_idx, key, 3, struct.pack("<q", val))

    def add_bool(self, obj_idx: int, key: str, val: bool):
        self._add(obj_idx, key, 5 if val else 4, b"")

    def add_bytes(self, obj_idx: int, key: str, data: bytes):
        self._add(obj_idx, key, 8, encode_varint(len(data)) + data)

    def add_nil(self, obj_idx: int, key: str):
        self._add(obj_idx, key, 9, b"")

    def add_ref(self, obj_idx: int, key: str, target_idx: int):
        self._add(obj_idx, key, 10, struct.pack("<I", target_idx))

    def make_nsstring(self, text: str) -> int:
        o = self.new_obj("NSString")
        self.add_bytes(o, "NS.bytes", text.encode("utf-8"))
        return o

    def make_nsarray(self, refs: list[int], mutable: bool = True) -> int:
        o = self.new_obj("NSMutableArray" if mutable else "NSArray")
        self.add_bool(o, "NSInlinedValue", True)
        for r in refs:
            self.add_ref(o, "UINibEncoderEmptyKey", r)
        return o

    def make_nsset(self, refs: list[int]) -> int:
        o = self.new_obj("NSMutableSet")
        self.add_bool(o, "NSInlinedValue", True)
        for r in refs:
            self.add_ref(o, "UINibEncoderEmptyKey", r)
        return o

    def serialize(self) -> bytes:
        obj_buf = bytearray()
        val_buf = bytearray()
        val_idx = 0
        for ci, props in self.objects:
            obj_buf += encode_varint(ci) + encode_varint(val_idx) + encode_varint(len(props))
            for ki, vtype, payload in props:
                val_buf += encode_varint(ki) + bytes([vtype]) + payload
                val_idx += 1

        key_buf = bytearray()
        for k in self.keys:
            kb = k.encode("utf-8")
            key_buf += encode_varint(len(kb)) + kb

        cls_buf = bytearray()
        for cname, extras in self.classes:
            cb = cname.encode("utf-8") + b"\x00"
            cls_buf += encode_varint(len(cb)) + encode_varint(len(extras))
            for ex in extras:
                cls_buf += struct.pack("<I", ex)
            cls_buf += cb

        oo = 50
        ko = oo + len(obj_buf)
        vo = ko + len(key_buf)
        co = vo + len(val_buf)

        hdr = b"NIBArchive" + struct.pack(
            "<IIIIIIIIII",
            1, 10,
            len(self.objects), oo,
            len(self.keys), ko,
            val_idx, vo,
            len(self.classes), co,
        )
        assert len(hdr) == 50
        return hdr + obj_buf + key_buf + val_buf + cls_buf


def parse_modifier_mask(mi_el: ET.Element) -> int:
    mm = mi_el.find("modifierMask")
    if mm is None:
        return MOD_COMMAND if mi_el.attrib.get("keyEquivalent") else 0
    # In Interface Builder XIB: command defaults to YES unless command="NO" if keyEquivalent is present,
    # or explicitly specified via command/option/control/shift="YES".
    mask = 0
    a = mm.attrib
    if a.get("shift") == "YES":
        mask |= MOD_SHIFT
    if a.get("control") == "YES":
        mask |= MOD_CONTROL
    if a.get("option") == "YES":
        mask |= MOD_OPTION
    if a.get("command") == "YES":
        mask |= MOD_COMMAND
    elif "command" not in a and mi_el.attrib.get("keyEquivalent"):
        # XIB omits command="YES" because it is the default when keyEquivalent is non-empty!
        mask |= MOD_COMMAND
    return mask


def compile_xib_to_nib(xib_path: Path, out_nib: Path):
    root_el = ET.parse(xib_path).getroot()
    objs_el = root_el.find("objects")
    if objs_el is None:
        raise RuntimeError(f"Missing <objects> in {xib_path}")

    b = NIBArchiveBuilder()
    top_obj = b.new_obj("NSObject")
    ib_data = b.new_obj("NSIBObjectData")
    b.add_ref(top_obj, "IB.objectdata", ib_data)
    b.add_int(top_obj, "IB.systemFontUpdateVersion", 1)

    # Map XIB id -> NIBArchive object index
    id_to_idx: dict[str, int] = {}
    # Object hierarchy pairs (child -> parent) & OID pairs (obj -> xib_id_str)
    obj_parent_pairs: list[tuple[int, int]] = []
    oid_pairs: list[tuple[int, str]] = []
    connections: list[int] = []

    # 1. Create File's Owner (-2), First Responder (-1), Application (-3), and top-level customObjects
    owner_idx = None
    custom_elements = objs_el.findall("customObject")
    for co in custom_elements:
        cid = co.attrib["id"]
        cls = co.attrib.get("customClass", "NSObject")
        if cid in ("-2", "-1", "-3"):
            o = b.new_obj("NSCustomObject")
            cls_str = b.make_nsstring(cls)
            cls_ref = b.new_obj("IBClassReference")
            b.add_ref(cls_ref, "IBClassName", cls_str)
            b.add_nil(cls_ref, "IBModuleName")
            b.add_nil(cls_ref, "IBModuleProvider")
            b.add_ref(o, "IBClassReference", cls_ref)
            b.add_ref(o, "NSClassName", cls_str)
            id_to_idx[cid] = o
            if cid == "-2":
                owner_idx = o
        else:
            # Top-level instantiated custom object (e.g. AppDelegate, NSFontManager) -> NSClassSwapper
            o = b.new_obj("NSClassSwapper")
            b.add_ref(o, "NSClassName", b.make_nsstring(cls))
            b.add_ref(o, "NSOriginalClassName", b.make_nsstring("NSObject"))
            b.add_bool(o, "NSInitializeWithInit", True)
            id_to_idx[cid] = o
            oid_pairs.append((o, cid))

    assert owner_idx is not None, "File's Owner (-2) missing in XIB"

    # Helper: NSString / NSLocalizableString for menu titles (enables MainMenu.strings localization!)
    def make_title(text: str, xib_id: str, prop: str) -> int:
        # Plain NSString works universally and avoids missing dev-key lookup mismatches;
        # macOS also localizes via MainMenu.strings using OIDs (`<id>.title`) when NSIBObjectData has NSOidsKeys/Values!
        return b.make_nsstring(text)

    # Deferred action connections (target may appear anywhere in XIB)
    pending_actions: list[tuple[int, str, str]] = []  # (src_item_idx, target_id, selector)

    def build_menu(menu_el: ET.Element, parent_obj: int) -> int:
        mid = menu_el.attrib.get("id", "")
        title = menu_el.attrib.get("title", "")
        sys_menu = menu_el.attrib.get("systemMenu", "")

        m_idx = b.new_obj("NSMenu")
        if mid:
            id_to_idx[mid] = m_idx
            oid_pairs.append((m_idx, mid))
        obj_parent_pairs.append((m_idx, parent_obj))

        b.add_ref(m_idx, "NSTitle", make_title(title, mid, "title"))
        if sys_menu in SYSTEM_MENU_NAMES:
            b.add_ref(m_idx, "NSName", b.make_nsstring(SYSTEM_MENU_NAMES[sys_menu]))

        item_refs: list[int] = []
        items_el = menu_el.find("items")
        if items_el is not None:
            for mi_el in items_el.findall("menuItem"):
                item_refs.append(build_menu_item(mi_el, m_idx))

        b.add_ref(m_idx, "NSMenuItems", b.make_nsarray(item_refs, mutable=True))
        return m_idx

    def build_menu_item(mi_el: ET.Element, parent_menu_idx: int) -> int:
        iid = mi_el.attrib.get("id", "")
        title = mi_el.attrib.get("title", "")
        is_sep = mi_el.attrib.get("isSeparatorItem") == "YES"
        enabled = mi_el.attrib.get("enabled", "YES") != "NO"
        keq = mi_el.attrib.get("keyEquivalent", "")
        ident = mi_el.attrib.get("identifier", "")
        tag_s = mi_el.attrib.get("tag")

        i_idx = b.new_obj("NSMenuItem")
        if iid:
            id_to_idx[iid] = i_idx
            oid_pairs.append((i_idx, iid))
        obj_parent_pairs.append((i_idx, parent_menu_idx))

        b.add_ref(i_idx, "NSMenu", parent_menu_idx)
        b.add_ref(i_idx, "NSTitle", make_title(title, iid, "title"))
        b.add_ref(i_idx, "NSKeyEquiv", b.make_nsstring(keq))
        b.add_int(i_idx, "NSKeyEquivModMask", parse_modifier_mask(mi_el))
        b.add_int(i_idx, "NSMnemonicLoc", 2147483647)  # NSNotFound (32-bit INT_MAX in AppKit nibs)
        if is_sep:
            b.add_bool(i_idx, "NSIsSeparator", True)
        if not enabled:
            b.add_bool(i_idx, "NSIsDisabled", True)
        if tag_s is not None:
            b.add_int(i_idx, "NSTag", int(tag_s))
        if ident:
            b.add_ref(i_idx, "NSMenuItemIdentifier", b.make_nsstring(ident))

        sub_el = mi_el.find("menu")
        if sub_el is not None:
            sub_idx = build_menu(sub_el, i_idx)
            b.add_ref(i_idx, "NSSubmenu", sub_idx)

        conns_el = mi_el.find("connections")
        if conns_el is not None:
            for act in conns_el.findall("action"):
                sel = act.attrib.get("selector", "")
                tgt = act.attrib.get("target", "-1")
                if sel:
                    pending_actions.append((i_idx, tgt, sel))
        return i_idx

    # 2. Register top-level objects as children of File's Owner
    for co in custom_elements:
        cid = co.attrib["id"]
        if cid not in ("-2",):
            obj_parent_pairs.append((id_to_idx[cid], owner_idx))

    # 3. Build top-level menus (Main Menu)
    for m_el in objs_el.findall("menu"):
        build_menu(m_el, owner_idx)

    # 4. Build outlet connections on customObjects (e.g. File's Owner.delegate -> AppDelegate)
    for co in custom_elements:
        src_idx = id_to_idx[co.attrib["id"]]
        conns_el = co.find("connections")
        if conns_el is None:
            continue
        for outlet in conns_el.findall("outlet"):
            prop = outlet.attrib["property"]
            dst_id = outlet.attrib["destination"]
            if dst_id in id_to_idx:
                c = b.new_obj("NSNibOutletConnector")
                b.add_ref(c, "NSSource", src_idx)
                b.add_ref(c, "NSDestination", id_to_idx[dst_id])
                b.add_ref(c, "NSLabel", b.make_nsstring(prop))
                b.add_nil(c, "NSChildControllerCreationSelectorName")
                connections.append(c)

    # 5. Build action connections (NSNibControlConnector)
    for src_idx, tgt_id, sel in pending_actions:
        dst_idx = id_to_idx.get(tgt_id, id_to_idx["-1"])
        c = b.new_obj("NSNibControlConnector")
        b.add_ref(c, "NSSource", src_idx)
        b.add_ref(c, "NSDestination", dst_idx)
        b.add_ref(c, "NSLabel", b.make_nsstring(sel))
        connections.append(c)
        # Also set NSTarget / NSAction on the NSMenuItem when target is a concrete object (not FirstResponder)
        if tgt_id != "-1":
            b.add_ref(src_idx, "NSTarget", dst_idx)
        b.add_ref(src_idx, "NSAction", b.make_nsstring(sel))

    # 6. Populate NSIBObjectData
    b.add_ref(ib_data, "NSRoot", owner_idx)
    b.add_ref(ib_data, "NSVisibleWindows", b.make_nsset([]))
    b.add_ref(ib_data, "NSConnections", b.make_nsarray(connections, mutable=True))
    b.add_ref(ib_data, "NSObjectsKeys", b.make_nsarray([k for k, _ in obj_parent_pairs], mutable=True))
    b.add_ref(ib_data, "NSObjectsValues", b.make_nsarray([v for _, v in obj_parent_pairs], mutable=True))
    b.add_ref(ib_data, "NSOidsKeys", b.make_nsarray([o for o, _ in oid_pairs], mutable=True))
    b.add_ref(ib_data, "NSOidsValues", b.make_nsarray([b.make_nsstring(s) for _, s in oid_pairs], mutable=True))
    b.add_ref(ib_data, "NSAccessibilityConnectors", b.make_nsarray([], mutable=True))
    b.add_ref(ib_data, "NSAccessibilityOidsKeys", b.make_nsarray([], mutable=True))
    b.add_ref(ib_data, "NSAccessibilityOidsValues", b.make_nsarray([], mutable=True))

    out_nib.parent.mkdir(parents=True, exist_ok=True)
    raw = b.serialize()
    out_nib.write_bytes(raw)
    print(
        f"Generated {out_nib} ({len(raw)} bytes, NIBArchive v1.10: "
        f"{len(b.objects)} objects, {len(connections)} connections, {len(b.classes)} classes)",
        flush=True,
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--xib", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    compile_xib_to_nib(args.xib, args.out)


if __name__ == "__main__":
    main()
