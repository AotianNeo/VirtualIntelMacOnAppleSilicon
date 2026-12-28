#!/usr/bin/env python3
"""Multi-VM control CLI wrapping ChimeraVM --guest-diagnostics-root.

Communicates exclusively through the host app's file-based Channel A diagnostics
protocol (ROOT/<MACHINE_IDENTIFIER>/{Session,Request,Running,Result}.json and
Frame.png). Never opens a competing QMP or guest-agent socket.

Background policy:
  - Always launch ChimeraVM with `--background --development-no-power-confirmation`
    (or `open -g -j -n ... --args ... --background`) during automated testing so the VM
    never steals macOS foreground focus.
  - QMP input-sequence and occluded Metal framebuffer capture work completely in the
    background; NEVER pass `--focus` in automated runs.

Examples:
  vag-ctl.py --diag-root /tmp/vag-diag-root list
  vag-ctl.py --diag-root /tmp/vag-diag-root --vm win10-x64 status
  vag-ctl.py --diag-root /tmp/vag-diag-root --vm winxp capture /tmp/xp.png
  vag-ctl.py --diag-root /tmp/vag-diag-root --vm win7 insert-disc /path/to/bench.iso --slot 1
  vag-ctl.py --diag-root /tmp/vag-diag-root --vm win7 exec C:\\Windows\\System32\\cmd.exe /c ver
"""
from __future__ import annotations

import argparse
import ctypes
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import shutil
import sys
import time
import uuid


DEFAULT_DIAG_ROOT = Path(os.environ.get("VAG_DIAG_ROOT", "/tmp/vag-diag-root"))

INSPECT_COMPONENTS = (
    "cpu",
    "pci",
    "devices",
    "memory-map",
    "media",
    "network",
    "interrupts",
    "phy",
    "link-history",
    "registers",
    "serial",
)

MODIFIER_ALIASES = {
    "ctrl": "ctrl",
    "lctrl": "ctrl",
    "rctrl": "ctrl_r",
    "alt": "alt",
    "lalt": "alt",
    "ralt": "alt_r",
    "shift": "shift",
    "lshift": "shift",
    "rshift": "shift_r",
    "win": "meta_l",
    "super": "meta_l",
    "cmd": "meta_l",
    "meta": "meta_l",
}

KEY_ALIASES = {
    "ret": "ret",
    "enter": "ret",
    "return": "ret",
    "esc": "esc",
    "escape": "esc",
    "tab": "tab",
    "space": "spc",
    "spc": "spc",
    "bs": "backspace",
    "backspace": "backspace",
    "del": "delete",
    "delete": "delete",
    "up": "up",
    "down": "down",
    "left": "left",
    "right": "right",
    "home": "home",
    "end": "end",
    "pgup": "pgup",
    "pgdn": "pgdn",
    "ins": "insert",
    "minus": "minus",
    "equal": "equal",
    "slash": "slash",
    "backslash": "backslash",
    "dot": "dot",
    "comma": "comma",
    "semicolon": "semicolon",
    "apostrophe": "apostrophe",
    "grave": "grave_accent",
    **{f"f{i}": f"f{i}" for i in range(1, 13)},
}

ASCII_TO_QCODE = {
    " ": ("spc", False),
    "\n": ("ret", False),
    "\t": ("tab", False),
    "-": ("minus", False),
    "_": ("minus", True),
    "=": ("equal", False),
    "+": ("equal", True),
    "[": ("bracket_left", False),
    "{": ("bracket_left", True),
    "]": ("bracket_right", False),
    "}": ("bracket_right", True),
    "\\": ("backslash", False),
    "|": ("backslash", True),
    ";": ("semicolon", False),
    ":": ("semicolon", True),
    "'": ("apostrophe", False),
    '"': ("apostrophe", True),
    "`": ("grave_accent", False),
    "~": ("grave_accent", True),
    ",": ("comma", False),
    "<": ("comma", True),
    ".": ("dot", False),
    ">": ("dot", True),
    "/": ("slash", False),
    "?": ("slash", True),
    "!": ("1", True),
    "@": ("2", True),
    "#": ("3", True),
    "$": ("4", True),
    "%": ("5", True),
    "^": ("6", True),
    "&": ("7", True),
    "*": ("8", True),
    "(": ("9", True),
    ")": ("0", True),
}


class VagCtlError(RuntimeError):
    """Structured error raised for diagnostic discovery or protocol failures."""


@dataclass
class DiscoveredVM:
    identifier: str
    diag_dir: Path
    session_id: str
    name: str
    guest: str
    guest_arch: str
    guest_build: str
    bundle_path: str
    pending: bool
    session_mtime: float

    def to_dict(self) -> dict:
        return {
            "identifier": self.identifier,
            "diagDir": str(self.diag_dir),
            "session": self.session_id,
            "name": self.name,
            "guest": self.guest,
            "guestArch": self.guest_arch,
            "guestBuild": self.guest_build,
            "bundlePath": self.bundle_path,
            "pending": self.pending,
            "sessionMtime": self.session_mtime,
        }


def _read_session_metadata(diag_dir: Path) -> dict | None:
    session_file = diag_dir / "Session.json"
    if not session_file.is_file():
        return None
    try:
        data = json.loads(session_file.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    return data


def discover_vms(diag_root: Path) -> list[DiscoveredVM]:
    """Scan a --guest-diagnostics-root directory for active VM sessions."""
    if not diag_root.is_dir():
        return []
    found: list[DiscoveredVM] = []

    # Support the case where someone points --diag-root at a single-VM diag dir directly.
    direct = _read_session_metadata(diag_root)
    if direct and isinstance(direct.get("Session"), str) and direct["Session"]:
        stat = (diag_root / "Session.json").stat()
        found.append(
            DiscoveredVM(
                identifier=str(direct.get("MachineIdentifier") or diag_root.name),
                diag_dir=diag_root.resolve(),
                session_id=direct["Session"],
                name=str(direct.get("Name") or diag_root.name),
                guest=str(direct.get("Guest") or ""),
                guest_arch=str(direct.get("GuestArch") or ""),
                guest_build=str(direct.get("GuestBuild") or ""),
                bundle_path=str(direct.get("BundlePath") or ""),
                pending=(diag_root / "Request.json").exists() or (diag_root / "Running.json").exists(),
                session_mtime=stat.st_mtime,
            )
        )
        return found

    for child in sorted(diag_root.iterdir()):
        if not child.is_dir():
            continue
        data = _read_session_metadata(child)
        if not data:
            continue
        session_id = data.get("Session")
        if not isinstance(session_id, str) or not session_id:
            continue
        stat = (child / "Session.json").stat()
        bundle_path = str(data.get("BundlePath") or data.get("VMPath") or "")
        name = str(data.get("Name") or (Path(bundle_path).stem if bundle_path else child.name))
        found.append(
            DiscoveredVM(
                identifier=str(data.get("MachineIdentifier") or child.name),
                diag_dir=child.resolve(),
                session_id=session_id,
                name=name,
                guest=str(data.get("Guest") or ""),
                guest_arch=str(data.get("GuestArch") or ""),
                guest_build=str(data.get("GuestBuild") or ""),
                bundle_path=bundle_path,
                pending=(child / "Request.json").exists() or (child / "Running.json").exists(),
                session_mtime=stat.st_mtime,
            )
        )
    return found


def resolve_vm_diag_dir(
    diag_dir: Path | None,
    diag_root: Path,
    vm_selector: str | None,
) -> Path:
    """Resolve the target VM diagnostics directory from explicit --diag-dir or --diag-root + --vm."""
    if diag_dir is not None:
        return diag_dir.resolve()

    vms = discover_vms(diag_root)
    if not vms:
        raise VagCtlError(
            f"No active VM sessions found under {diag_root}. "
            "Launch ChimeraVM.app with --guest-diagnostics-root <DIR>."
        )

    if not vm_selector:
        if len(vms) == 1:
            return vms[0].diag_dir
        ids = ", ".join(f"{v.identifier} ({v.name})" for v in vms)
        raise VagCtlError(
            f"Multiple VM sessions active under {diag_root}; specify --vm <id|name>. "
            f"Candidates: {ids}"
        )

    sel = vm_selector.strip().lower()
    # 1. Exact match on identifier, directory name, or VM name
    exact = [
        v for v in vms
        if v.identifier.lower() == sel
        or v.diag_dir.name.lower() == sel
        or v.name.lower() == sel
    ]
    if len(exact) == 1:
        return exact[0].diag_dir
    if len(exact) > 1:
        ids = ", ".join(v.identifier for v in exact)
        raise VagCtlError(f"Ambiguous --vm '{vm_selector}'; matched: {ids}")

    # 2. Prefix / substring match on identifier, dir name, name, or guest family
    partial = [
        v for v in vms
        if v.identifier.lower().startswith(sel)
        or v.diag_dir.name.lower().startswith(sel)
        or sel in v.name.lower()
        or (v.guest and v.guest.lower() == sel)
    ]
    if len(partial) == 1:
        return partial[0].diag_dir
    if len(partial) > 1:
        ids = ", ".join(f"{v.identifier} ({v.name})" for v in partial)
        raise VagCtlError(f"Ambiguous --vm '{vm_selector}'; matched multiple VMs: {ids}")

    ids = ", ".join(f"{v.identifier} ({v.name})" for v in vms)
    raise VagCtlError(f"VM '{vm_selector}' not found under {diag_root}. Active: {ids}")


def send_diag_request(
    diag_dir: Path,
    command: dict,
    timeout: float = 30.0,
    private_stdin_bytes: bytes | None = None,
) -> dict:
    """Send a bounded Channel A Request.json atomically and await matching RequestID result."""
    session_file = diag_dir / "Session.json"
    if not session_file.is_file():
        raise VagCtlError(f"Session.json not found in {diag_dir}")

    try:
        binding = json.loads(session_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise VagCtlError(f"Failed to read Session.json in {diag_dir}: {exc}") from exc
    if not isinstance(binding, dict):
        raise VagCtlError(f"Invalid Session.json in {diag_dir}: expected JSON object")
    session = binding.get("Session")
    if not isinstance(session, str) or not session:
        raise VagCtlError(f"Invalid Session.json in {diag_dir}: missing Session")

    req_fp = diag_dir / "Request.json"
    run_fp = diag_dir / "Running.json"
    res_fp = diag_dir / "Result.json"

    wait_busy = time.monotonic() + min(5.0, timeout)
    while req_fp.exists() or run_fp.exists():
        if time.monotonic() >= wait_busy:
            raise VagCtlError(
                f"A diagnostic request is already pending in {diag_dir}; inspect Running.json before retrying."
            )
        time.sleep(0.02)

    rid = str(uuid.uuid4())
    payload = {**command, "Session": session, "RequestID": rid}

    staged_input: Path | None = None
    if private_stdin_bytes is not None:
        if "Executable" not in payload:
            raise VagCtlError("Private stdin is only supported for guest Executable requests.")
        in_fp = diag_dir / "Input.bin"
        tmp_in = diag_dir / f".Input-{os.getpid()}-{rid[:8]}.tmp"
        try:
            fd = os.open(tmp_in, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except OSError as exc:
            raise VagCtlError(f"Failed to stage private stdin in {diag_dir}: {exc}") from exc
        try:
            view = memoryview(private_stdin_bytes)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
        except Exception as exc:
            os.close(fd)
            tmp_in.unlink(missing_ok=True)
            raise VagCtlError(f"Failed to write private stdin in {diag_dir}: {exc}") from exc
        os.close(fd)
        try:
            os.replace(tmp_in, in_fp)
        except OSError as exc:
            tmp_in.unlink(missing_ok=True)
            raise VagCtlError(f"Failed to install private stdin Input.bin in {diag_dir}: {exc}") from exc
        staged_input = in_fp
        payload["PrivateInput"] = "Input.bin"

    try:
        res_fp.unlink(missing_ok=True)
    except OSError:
        pass
    tmp_fp = diag_dir / f".Request-{os.getpid()}-{rid[:8]}.tmp"
    try:
        tmp_fp.write_text(json.dumps(payload), encoding="utf-8")
        os.replace(tmp_fp, req_fp)
    except OSError as exc:
        tmp_fp.unlink(missing_ok=True)
        if staged_input is not None:
            staged_input.unlink(missing_ok=True)
        raise VagCtlError(f"Failed to submit Request.json in {diag_dir}: {exc}") from exc
    except Exception:
        tmp_fp.unlink(missing_ok=True)
        if staged_input is not None:
            staged_input.unlink(missing_ok=True)
        raise

    start = time.monotonic()
    deadline = start + timeout
    while time.monotonic() < deadline:
        if res_fp.is_file():
            try:
                response = json.loads(res_fp.read_text(encoding="utf-8"))
            except Exception:
                response = None
            if isinstance(response, dict) and response.get("RequestID") == rid:
                return response
        if session_file.is_file():
            try:
                cur_session = json.loads(session_file.read_text(encoding="utf-8")).get("Session")
            except Exception:
                cur_session = session
            if cur_session != session:
                raise VagCtlError(
                    "The VM session changed before a result was observed. "
                    "No request was replayed; inspect the new session before retrying."
                )
        time.sleep(0.02 if (time.monotonic() - start) < 2.0 else 0.1)

    raise VagCtlError(
        f"Timed out after {timeout:.1f}s waiting for Result.json (RequestID={rid}). "
        "The guest command may still be running; do not blindly retry."
    )


def qkey_event(qcode: str, down: bool) -> dict:
    return {"type": "key", "data": {"down": down, "key": {"type": "qcode", "data": qcode}}}


def qabs_events(nx: int, ny: int) -> list[dict]:
    nx = max(0, min(32767, int(nx)))
    ny = max(0, min(32767, int(ny)))
    return [
        {"type": "abs", "data": {"axis": "x", "value": nx}},
        {"type": "abs", "data": {"axis": "y", "value": ny}},
    ]


def qbtn_event(button: str, down: bool) -> dict:
    return {"type": "btn", "data": {"button": button, "down": down}}


def build_key_events(combo: str) -> list[dict]:
    parts = [p.strip().lower() for p in combo.split("+") if p.strip()]
    if not parts:
        raise VagCtlError("Empty key combo")
    qcodes: list[str] = []
    for p in parts:
        if p in MODIFIER_ALIASES:
            qcodes.append(MODIFIER_ALIASES[p])
        elif p in KEY_ALIASES:
            qcodes.append(KEY_ALIASES[p])
        elif len(p) == 1 and (p.isascii() and p.isalnum()):
            qcodes.append(p)
        else:
            raise VagCtlError(f"Unsupported key token: '{p}'")
    events = [qkey_event(c, True) for c in qcodes]
    events.extend(qkey_event(c, False) for c in reversed(qcodes))
    return events


def build_type_events(text: str) -> list[dict]:
    events: list[dict] = []
    for ch in text:
        if ch in ASCII_TO_QCODE:
            qcode, need_shift = ASCII_TO_QCODE[ch]
        elif ch.isascii() and ch.isalpha():
            qcode, need_shift = ch.lower(), ch.isupper()
        elif ch.isascii() and ch.isdigit():
            qcode, need_shift = ch, False
        else:
            raise VagCtlError(f"Unsupported non-ASCII/unmapped character in type: {ch!r}")
        if need_shift:
            events.append(qkey_event("shift", True))
        events.append(qkey_event(qcode, True))
        events.append(qkey_event(qcode, False))
        if need_shift:
            events.append(qkey_event("shift", False))
    return events


def normalize_coord(val: float | str, max_px: int | None) -> int:
    raw_str = val if isinstance(val, str) else None
    try:
        fval = float(val)
    except (TypeError, ValueError) as exc:
        raise VagCtlError(f"Invalid coordinate value: {val!r}") from exc
    if not math.isfinite(fval):
        raise VagCtlError(f"Coordinate must be finite, got: {val!r}")
    if max_px is not None:
        if max_px <= 1:
            return 0
        return max(0, min(32767, int(round((fval / float(max_px - 1)) * 32767.0))))
    is_normalized_fraction = (
        (0.0 < fval < 1.0)
        or (raw_str is not None and "." in raw_str and 0.0 <= fval <= 1.0)
        or (raw_str is None and isinstance(val, float) and 0.0 <= fval <= 1.0)
    )
    if is_normalized_fraction:
        return int(round(fval * 32767.0))
    return max(0, min(32767, int(round(fval))))


def build_click_events(
    x: float | str,
    y: float | str,
    button: str = "left",
    double: bool = False,
    pixels: str | None = None,
) -> list[dict]:
    w = h = None
    if pixels:
        if "x" not in pixels.lower():
            raise VagCtlError(f"Invalid --pixels format '{pixels}', expected WxH (e.g. 1280x800)")
        ws, hs = pixels.lower().split("x", 1)
        try:
            w, h = int(ws), int(hs)
        except ValueError as exc:
            raise VagCtlError(f"Invalid --pixels dimensions '{pixels}', expected positive integers WxH") from exc
        if w <= 0 or h <= 0:
            raise VagCtlError(f"Invalid --pixels dimensions '{pixels}', width and height must be > 0")
    nx = normalize_coord(x, w)
    ny = normalize_coord(y, h)
    events = qabs_events(nx, ny)
    clicks = 2 if double else 1
    for _ in range(clicks):
        events.append(qbtn_event(button, True))
        events.append(qbtn_event(button, False))
    return events


def _emit(data: object, as_json: bool) -> None:
    if as_json or isinstance(data, (dict, list)):
        print(json.dumps(data, indent=2, ensure_ascii=False))
    else:
        print(data)


def _exit_code_from_response(resp: dict) -> int:
    if resp.get("TimedOut"):
        ec = resp.get("ExitCode", 124)
        return int(ec) if isinstance(ec, int) and ec != 0 else 124
    if resp.get("Error"):
        return 1
    if resp.get("OK") is False:
        ec = resp.get("ExitCode", 1)
        return int(ec) if isinstance(ec, int) and ec != 0 else 1
    ec = resp.get("ExitCode", 0)
    return int(ec) if isinstance(ec, int) else 0


def _read_json_optional(path: Path) -> dict | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


_WINDOWS_GUEST_CACHE: dict[tuple[str, str], bool] = {}


def _is_windows_guest_session(diag_dir: Path, *, probe_if_unknown: bool = True) -> bool:
    info = _read_json_optional(diag_dir / "Session.json") or {}
    guest = str(info.get("Guest") or "").strip().lower()
    if guest:
        return guest.startswith(("win", "vista", "longhorn"))
    if not probe_if_unknown:
        return False
    sess = str(info.get("Session") or "")
    key = (str(diag_dir.resolve()), sess)
    if key in _WINDOWS_GUEST_CACHE:
        return _WINDOWS_GUEST_CACHE[key]
    try:
        resp = send_diag_request(diag_dir, {"Action": "windows-agent-state"}, timeout=5.0)
        is_win = ("Connected" in resp) or (str(resp.get("Error") or "") != "Not a Windows guest.")
        if sess:
            _WINDOWS_GUEST_CACHE[key] = is_win
        return is_win
    except VagCtlError:
        return False


def _windows_quote_arg(arg: str) -> str:
    """Quote a single argument using Windows CommandLineToArgvW rules."""
    if arg == "":
        return '""'
    if not any(ch in arg for ch in (' ', '\t', '"', '\n', '\v')):
        return arg
    out = ['"']
    backslashes = 0
    for ch in arg:
        if ch == '\\':
            backslashes += 1
        elif ch == '"':
            out.append('\\' * (backslashes * 2 + 1))
            out.append('"')
            backslashes = 0
        else:
            if backslashes:
                out.append('\\' * backslashes)
                backslashes = 0
            out.append(ch)
    if backslashes:
        out.append('\\' * (backslashes * 2))
    out.append('"')
    return "".join(out)


def cmd_list(args: argparse.Namespace) -> int:
    vms = discover_vms(args.diag_root)
    if args.json:
        _emit([v.to_dict() for v in vms], True)
        return 0
    if not vms:
        print(f"No active VM sessions under {args.diag_root}")
        return 0
    for v in vms:
        state = "PENDING" if v.pending else "READY"
        guest_str = f" guest={v.guest}" if v.guest else ""
        print(f"{v.identifier}\t{state}\tname={v.name}{guest_str}\tsession={v.session_id[:8]}...\tdir={v.diag_dir}")
    return 0


# Darwin sys/resource.h (RUSAGE_INFO_V0) and sys/sysctl.h (vm.swapusage).
class RUsage(ctypes.Structure):
    _fields_ = [("uuid", ctypes.c_ubyte * 16)] + [
        (field, ctypes.c_uint64) for field in (
            "user", "system", "idle_wakeups", "interrupt_wakeups", "pageins",
            "wired", "resident", "footprint", "start", "exit",
        )
    ]


class SwapUsage(ctypes.Structure):
    _fields_ = [("total", ctypes.c_uint64), ("available", ctypes.c_uint64),
                ("used", ctypes.c_uint64), ("page_size", ctypes.c_uint32),
                ("encrypted", ctypes.c_int)]


_MAX_CHILD_PID_CAPACITY = 65536
_PERFORMANCE_SAMPLE_KEYS = ("ConfiguredMiB", "VCPUs", "AgentConnected", "Visible", "Frame")


def _load_darwin_lib() -> ctypes.CDLL:
    lib = ctypes.CDLL(None)
    lib.sysctlbyname.argtypes = [
        ctypes.c_char_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_void_p,
        ctypes.c_size_t,
    ]
    lib.sysctlbyname.restype = ctypes.c_int
    lib.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
    lib.proc_pid_rusage.restype = ctypes.c_int
    lib.proc_listchildpids.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
    lib.proc_listchildpids.restype = ctypes.c_int
    lib.mach_timebase_info.argtypes = [ctypes.c_void_p]
    lib.mach_timebase_info.restype = ctypes.c_int
    return lib


def read_sysctl(lib, key, value):
    size = ctypes.c_size_t(ctypes.sizeof(value))
    if lib.sysctlbyname(key, ctypes.byref(value), ctypes.byref(size), None, 0) or size.value != ctypes.sizeof(value):
        raise VagCtlError(f"Unable to read {key.decode()}")
    return value


def process_tree(lib, root):
    """Return (pid, start time) -> (CPU ticks, footprint), including render workers."""
    pending = [root]
    seen = set()
    result = {}
    while pending:
        pid = pending.pop()
        if pid <= 0 or pid in seen:
            continue
        seen.add(pid)
        usage = RUsage()
        if lib.proc_pid_rusage(pid, 0, ctypes.byref(usage)):
            if pid == root:
                raise VagCtlError("QEMU process unavailable")
            continue  # A short-lived worker may have exited between calls.
        result[pid, usage.start] = (usage.user + usage.system, usage.footprint)
        capacity = 16
        while True:
            children = (ctypes.c_int * capacity)()
            count = lib.proc_listchildpids(pid, children, ctypes.sizeof(children))
            if count < 0:
                if pid == root:
                    raise VagCtlError(f"Cannot enumerate children of PID {pid}")
                break  # A short-lived worker may have exited between calls.
            if count < capacity or capacity >= _MAX_CHILD_PID_CAPACITY:
                pending.extend(children[:min(count, capacity)])
                break
            capacity = min(capacity * 2, _MAX_CHILD_PID_CAPACITY)
    return result


def cpu_percent(previous, current, seconds, ns_per_tick):
    # Count only workers seen at both endpoints, never subtract a departed
    # worker's lifetime or charge a reused PID's lifetime to one interval.
    if not (seconds > 0):
        return 0.0
    ticks = sum(max(0, current[k][0] - previous[k][0]) for k in current.keys() & previous.keys())
    return ticks * ns_per_tick / (seconds * 1e7)


def cmd_sample(args: argparse.Namespace) -> int:
    if sys.platform != "darwin":
        raise VagCtlError("Resource sampling requires a macOS host")
    if args.samples < 1 or not math.isfinite(args.interval) or args.interval < 0.1:
        raise VagCtlError("Use at least one sample and a finite interval >= 0.1 seconds")
    directory = resolve_vm_diag_dir(args.diag_dir, args.diag_root, args.vm)
    lib = _load_darwin_lib()
    timebase = (ctypes.c_uint32 * 2)()
    if lib.mach_timebase_info(ctypes.byref(timebase)) or not timebase[1]:
        raise VagCtlError("Cannot determine the Mach clock rate")
    previous = None
    for index in range(args.samples):
        if previous is not None:
            time.sleep(max(0, last + args.interval - time.monotonic()))
        reply = send_diag_request(directory, {"Action": "performance-sample"}, timeout=args.timeout)
        if reply.get("Error"):
            raise VagCtlError(reply["Error"])
        pid = reply.get("QemuPID")
        if (
            isinstance(pid, bool)
            or not isinstance(pid, int)
            or pid <= 0
            or not isinstance(reply.get("Session"), str)
            or not reply["Session"]
        ):
            raise VagCtlError("Expected a running VM with performance-sample support")
        missing = [key for key in _PERFORMANCE_SAMPLE_KEYS if key not in reply]
        if missing:
            raise VagCtlError(
                f"Incomplete performance-sample reply; missing: {', '.join(missing)}"
            )
        tree = process_tree(lib, pid)
        now = time.monotonic()
        identity = (reply["Session"], next(iter(tree)))
        if previous is None:
            initial = identity
            start = now
            cpu = None
        elif identity != initial:
            raise VagCtlError("VM session or QEMU process changed during sampling")
        else:
            cpu = cpu_percent(previous, tree, now - last, timebase[0] / timebase[1])
        pressure = read_sysctl(lib, b"kern.memorystatus_vm_pressure_level", ctypes.c_int()).value
        swap = read_sysctl(lib, b"vm.swapusage", SwapUsage())
        row = {key: reply[key] for key in _PERFORMANCE_SAMPLE_KEYS}
        row.update(ElapsedSeconds=now-start, CPUPercent=cpu, Processes=len(tree),
                   FootprintBytes=sum(item[1] for item in tree.values()),
                   HostPressureLevel=pressure, HostSwapUsedBytes=swap.used)
        print(json.dumps(row, sort_keys=True), flush=True)
        previous, last = tree, now
    return 0


def cmd_simple_action(args: argparse.Namespace, action_payload: dict) -> int:
    diag_dir = resolve_vm_diag_dir(args.diag_dir, args.diag_root, args.vm)
    resp = send_diag_request(diag_dir, action_payload, timeout=args.timeout)
    _emit(resp, True)
    return _exit_code_from_response(resp)


def cmd_capture(args: argparse.Namespace) -> int:
    diag_dir = resolve_vm_diag_dir(args.diag_dir, args.diag_root, args.vm)
    frame_fp = diag_dir / "Frame.png"
    resp = send_diag_request(diag_dir, {"Action": "capture"}, timeout=args.timeout)
    if resp.get("Error"):
        _emit(resp, True)
        return 1
    if not frame_fp.is_file():
        raise VagCtlError(f"Capture succeeded but {frame_fp} was not found")
    out_fp = Path(args.output).resolve()
    try:
        out_fp.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise VagCtlError(f"Failed to create output directory for {out_fp}: {exc}") from exc
    tmp_out = out_fp.parent / f".{out_fp.name}.{os.getpid()}.tmp"
    try:
        shutil.copy2(frame_fp, tmp_out)
        os.replace(tmp_out, out_fp)
    except OSError as exc:
        raise VagCtlError(f"Failed to write captured PNG to {out_fp}: {exc}") from exc
    finally:
        tmp_out.unlink(missing_ok=True)
    out_info = {**resp, "SavedTo": str(out_fp), "Bytes": out_fp.stat().st_size}
    _emit(out_info, True)
    return 0


def _send_input_steps(
    diag_dir: Path,
    steps: list[dict],
    raw_fallback_events: list[dict],
    timeout: float = 30.0,
    focus: bool = False,
) -> dict:
    """Send timed input-sequence chunks (safe for USB HID xHCI), falling back to chunked raw input."""
    total_exec = 0
    last_resp: dict = {}
    for i in range(0, len(steps), 100):
        chunk = steps[i : i + 100]
        resp = send_diag_request(
            diag_dir,
            {"Action": "input-sequence", "Focus": bool(focus and i == 0), "Steps": chunk},
            timeout=timeout,
        )
        err = str(resp.get("Error") or "")
        if err and i == 0:
            # Older app builds / unit-test mocks may only implement Action="input" (max 64 events/batch).
            total_cnt = 0
            for j in range(0, len(raw_fallback_events), 48):
                fb = send_diag_request(
                    diag_dir,
                    {"Action": "input", "Events": raw_fallback_events[j : j + 48]},
                    timeout=timeout,
                )
                if fb.get("Error"):
                    return fb
                total_cnt += int(fb.get("Count", len(raw_fallback_events[j : j + 48])))
                last_resp = fb
            if isinstance(last_resp, dict) and "Count" in last_resp:
                last_resp = {**last_resp, "Count": total_cnt}
            return last_resp
        if err:
            return resp
        total_exec += int(resp.get("Executed", len(chunk)))
        last_resp = resp
    return {**last_resp, "Executed": total_exec}


def cmd_click(args: argparse.Namespace) -> int:
    diag_dir = resolve_vm_diag_dir(args.diag_dir, args.diag_root, args.vm)
    events = build_click_events(args.x, args.y, button=args.button, double=args.double, pixels=args.pixels)
    steps: list[dict] = [{"Events": events[:2], "DelayMs": 35}]
    for ev in events[2:]:
        steps.append({"Events": [ev], "DelayMs": 40})
    resp = _send_input_steps(diag_dir, steps, events, timeout=args.timeout, focus=bool(getattr(args, "focus", False)))
    _emit(resp, True)
    return _exit_code_from_response(resp)


def cmd_key(args: argparse.Namespace) -> int:
    diag_dir = resolve_vm_diag_dir(args.diag_dir, args.diag_root, args.vm)
    events = build_key_events(args.combo)
    steps = [{"Events": [ev], "DelayMs": 35} for ev in events]
    resp = _send_input_steps(diag_dir, steps, events, timeout=args.timeout, focus=bool(getattr(args, "focus", False)))
    _emit(resp, True)
    return _exit_code_from_response(resp)


def cmd_type(args: argparse.Namespace) -> int:
    diag_dir = resolve_vm_diag_dir(args.diag_dir, args.diag_root, args.vm)
    events = build_type_events(args.text)
    if getattr(args, "enter", False):
        events.extend([qkey_event("ret", True), qkey_event("ret", False)])
    steps = [{"Events": [ev], "DelayMs": 20} for ev in events]
    resp = _send_input_steps(diag_dir, steps, events, timeout=args.timeout, focus=bool(getattr(args, "focus", False)))
    _emit(resp, True)
    return _exit_code_from_response(resp)


def cmd_input_json(args: argparse.Namespace) -> int:
    try:
        events = json.loads(args.events_json)
    except json.JSONDecodeError as exc:
        raise VagCtlError(f"Invalid events_json: {exc}") from exc
    if not isinstance(events, list):
        raise VagCtlError("events_json must decode to a JSON array")
    return cmd_simple_action(args, {"Action": "input", "Events": events})


def cmd_insert_disc(args: argparse.Namespace) -> int:
    iso_path = str(Path(args.path).resolve())
    return cmd_simple_action(args, {"Action": "insert-disc", "Path": iso_path, "Slot": args.slot})


def cmd_eject_disc(args: argparse.Namespace) -> int:
    return cmd_simple_action(args, {"Action": "insert-disc", "Path": "", "Slot": args.slot})


def cmd_exec(args: argparse.Namespace) -> int:
    diag_dir = resolve_vm_diag_dir(args.diag_dir, args.diag_root, args.vm)
    stdin_bytes = None
    if args.private_stdin_file:
        try:
            stdin_bytes = Path(args.private_stdin_file).read_bytes()
        except OSError as exc:
            raise VagCtlError(f"Failed to read --private-stdin-file '{args.private_stdin_file}': {exc}") from exc
        payload = {"Executable": args.program, "Arguments": args.program_args}
        resp = send_diag_request(diag_dir, payload, timeout=args.timeout, private_stdin_bytes=stdin_bytes)
        _emit(resp, True)
        return _exit_code_from_response(resp)

    use_windows = bool(
        args.windows
        or args.elevated
        or args.cwd
        or args.no_shell
        or args.shell
        or _is_windows_guest_session(diag_dir)
    )
    if use_windows:
        shell = not bool(args.no_shell)
        if shell:
            command = " ".join([args.program, *args.program_args]) if args.program_args else args.program
        else:
            command = " ".join(_windows_quote_arg(tok) for tok in [args.program, *args.program_args])
        timeout_ms = int(max(1000, min(600000, round(args.timeout * 1000.0))))
        payload: dict = {
            "Action": "windows-exec",
            "Command": command,
            "Shell": shell,
            "Elevated": bool(args.elevated),
            "TimeoutMs": timeout_ms,
        }
        if args.cwd:
            payload["Cwd"] = args.cwd
        obs_timeout = max(args.timeout, timeout_ms / 1000.0) + 20.0
        resp = send_diag_request(diag_dir, payload, timeout=obs_timeout)
        if args.raw:
            out_txt = str(resp.get("Stdout") or "")
            err_txt = str(resp.get("Stderr") or "")
            if out_txt:
                sys.stdout.write(out_txt)
                if not out_txt.endswith("\n"):
                    sys.stdout.write("\n")
            if err_txt:
                sys.stderr.write(err_txt)
                if not err_txt.endswith("\n"):
                    sys.stderr.write("\n")
            if resp.get("Error"):
                sys.stderr.write(f"ERROR: {resp['Error']}\n")
        else:
            _emit(resp, True)
        return _exit_code_from_response(resp)

    payload = {"Executable": args.program, "Arguments": args.program_args}
    resp = send_diag_request(diag_dir, payload, timeout=args.timeout)
    _emit(resp, True)
    return _exit_code_from_response(resp)


def cmd_stage_http(args: argparse.Namespace) -> int:
    diag_dir = resolve_vm_diag_dir(args.diag_dir, args.diag_root, args.vm)
    timeout_ms = int(max(1000, min(600000, round(args.timeout * 1000.0))))
    payload: dict = {
        "Action": "windows-stage-http",
        "URL": args.url,
        "Dest": args.dest,
        "TimeoutMs": timeout_ms,
    }
    if args.sha256:
        payload["Sha256"] = args.sha256.strip().lower()
    resp = send_diag_request(diag_dir, payload, timeout=max(args.timeout, timeout_ms / 1000.0) + 20.0)
    _emit(resp, True)
    return _exit_code_from_response(resp)


def cmd_events(args: argparse.Namespace) -> int:
    diag_dir = resolve_vm_diag_dir(args.diag_dir, args.diag_root, args.vm)
    timeout_ms = int(max(1000, min(120000, round(args.timeout * 1000.0))))
    payload = {
        "Action": "windows-query-events",
        "Log": args.log,
        "MaxCount": max(1, min(100, int(args.max_count))),
        "TimeoutMs": timeout_ms,
    }
    resp = send_diag_request(diag_dir, payload, timeout=max(args.timeout, timeout_ms / 1000.0) + 15.0)
    _emit(resp, True)
    return _exit_code_from_response(resp)


def cmd_install_driver(args: argparse.Namespace) -> int:
    diag_dir = resolve_vm_diag_dir(args.diag_dir, args.diag_root, args.vm)
    timeout_ms = int(max(5000, min(600000, round(args.timeout * 1000.0))))
    payload: dict = {
        "Action": "windows-install-driver",
        "Inf": args.inf,
        "Elevated": not bool(args.no_elevated),
        "TimeoutMs": timeout_ms,
    }
    if args.cert:
        payload["Cert"] = args.cert
    resp = send_diag_request(diag_dir, payload, timeout=max(args.timeout, timeout_ms / 1000.0) + 20.0)
    _emit(resp, True)
    return _exit_code_from_response(resp)


def _win_exec(
    diag_dir: Path,
    command: str,
    *,
    elevated: bool = True,
    shell: bool = True,
    timeout_s: float = 180.0,
) -> dict:
    timeout_ms = int(max(1000, min(600000, round(timeout_s * 1000.0))))
    return send_diag_request(
        diag_dir,
        {
            "Action": "windows-exec",
            "Command": command,
            "Shell": shell,
            "Elevated": elevated,
            "TimeoutMs": timeout_ms,
        },
        timeout=max(timeout_s, timeout_ms / 1000.0) + 20.0,
    )


def _win_stage_http(
    diag_dir: Path,
    url: str,
    dest: str,
    sha256: str = "",
    timeout_s: float = 180.0,
) -> dict:
    timeout_ms = int(max(1000, min(600000, round(timeout_s * 1000.0))))
    payload: dict = {
        "Action": "windows-stage-http",
        "URL": url,
        "Dest": dest,
        "TimeoutMs": timeout_ms,
    }
    if sha256:
        payload["Sha256"] = sha256.strip().lower()
    return send_diag_request(diag_dir, payload, timeout=max(timeout_s, timeout_ms / 1000.0) + 20.0)


def cmd_wait_ready(args: argparse.Namespace) -> int:
    deadline = time.monotonic() + args.timeout
    last_err = "No VM session yet"
    while time.monotonic() < deadline:
        try:
            diag_dir = resolve_vm_diag_dir(args.diag_dir, args.diag_root, args.vm)
            remaining = max(1.0, deadline - time.monotonic())
            if _is_windows_guest_session(diag_dir):
                resp = send_diag_request(diag_dir, {"Action": "windows-agent-state"}, timeout=min(10.0, remaining))
                if not resp.get("Error") and resp.get("Connected"):
                    _emit({"ready": True, "diagDir": str(diag_dir), "status": resp}, True)
                    return 0
                last_err = str(resp.get("Error") or "Windows Guest Agent not connected")
            else:
                resp = send_diag_request(diag_dir, {"Action": "status-probe"}, timeout=min(10.0, remaining))
                if not resp.get("Error"):
                    _emit({"ready": True, "diagDir": str(diag_dir), "status": resp}, True)
                    return 0
                last_err = str(resp.get("Error"))
        except VagCtlError as exc:
            last_err = str(exc)
        time.sleep(args.poll_interval)
    raise VagCtlError(f"VM did not become ready within {args.timeout:.1f}s (last error: {last_err})")


def cmd_logs(args: argparse.Namespace) -> int:
    bundle = Path(args.vm_bundle).resolve()
    state = bundle / "State"
    log_fp = state / ("session.log" if args.which == "session" else "serial.log")
    # ChimeraVM names the first UART log serial.log. Keep upstream bundles readable.
    if args.which == "com1" and not log_fp.exists() and (state / "com1.log").is_file():
        log_fp = state / "com1.log"
    if not log_fp.is_file():
        raise VagCtlError(f"Log file not found: {log_fp}")
    try:
        text = log_fp.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise VagCtlError(f"Failed to read log file {log_fp}: {exc}") from exc
    if args.tail and args.tail > 0:
        lines = text.splitlines()
        text = "\n".join(lines[-args.tail:]) + ("\n" if lines else "")
    sys.stdout.write(text)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vag-ctl.py",
        description="Multi-VM Channel A diagnostics & control CLI for ChimeraVM.",
    )
    p.add_argument(
        "--diag-root",
        type=Path,
        default=DEFAULT_DIAG_ROOT,
        help=f"Host app --guest-diagnostics-root directory (default: {DEFAULT_DIAG_ROOT})",
    )
    p.add_argument(
        "--diag-dir",
        type=Path,
        default=None,
        help="Explicit single-VM diagnostics directory override (takes precedence over --diag-root/--vm)",
    )
    p.add_argument(
        "--vm",
        default=os.environ.get("VAG_VM"),
        help="Target VM identifier, directory prefix, or name under --diag-root",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Request observation timeout in seconds (default: 30)",
    )
    p.add_argument("--json", action="store_true", help="Emit JSON output where applicable")

    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("list", help="List active VM sessions under --diag-root")
    sp.set_defaults(func=cmd_list)

    sp = sub.add_parser("sample", help="Sample VM resources and presentation timing as JSON Lines")
    sp.add_argument("--samples", type=int, default=61, help="Number of observations (first seeds CPU)")
    sp.add_argument("--interval", type=float, default=1.0, help="Seconds between observations")
    sp.set_defaults(func=cmd_sample)

    sp = sub.add_parser("status", help="Run read-only status-probe")
    sp.set_defaults(func=lambda a: cmd_simple_action(a, {"Action": "status-probe"}))

    sp = sub.add_parser("agent-state", help="Query Windows COM2 guest agent diagnostic state")
    sp.set_defaults(func=lambda a: cmd_simple_action(a, {"Action": "windows-agent-state"}))

    sp = sub.add_parser("virtiofs-stats", help="Query in-process QEMU virtio-fs-pci backend stats via Channel A")
    sp.add_argument("--reset", action="store_true", help="Reset backend counters after reading")
    sp.set_defaults(func=lambda a: cmd_simple_action(a, {"Action": "virtiofs-stats", "Reset": bool(a.reset)}))

    sp = sub.add_parser("capture", help="Capture Metal framebuffer PNG")
    sp.add_argument("output", help="Destination PNG file path")
    sp.set_defaults(func=cmd_capture)

    sp = sub.add_parser("click", help="Move absolute pointer and click")
    sp.add_argument("x", help="X coordinate (0.0..1.0 decimal fraction, 0..32767 raw int, or pixel with --pixels)")
    sp.add_argument("y", help="Y coordinate")
    sp.add_argument("--button", choices=("left", "right", "middle"), default="left")
    sp.add_argument("--double", action="store_true")
    sp.add_argument("--pixels", help="Screen resolution WxH to convert pixel coords (e.g. 1280x800)")
    sp.add_argument("--focus", action="store_true", help="Bring VM window to foreground (AVOID in automation; ignored under --background)")
    sp.set_defaults(func=cmd_click)

    sp = sub.add_parser("key", help="Send QKeyCode key combo (e.g. alt+f4, win+r, ret)")
    sp.add_argument("combo")
    sp.add_argument("--focus", action="store_true", help="Bring VM window to foreground (AVOID in automation; ignored under --background)")
    sp.set_defaults(func=cmd_key)

    sp = sub.add_parser("type", help="Type ASCII text via timed USB HID keyboard events")
    sp.add_argument("text")
    sp.add_argument("--enter", action="store_true", help="Press Enter after typing text")
    sp.add_argument("--focus", action="store_true", help="Bring VM window to foreground (AVOID in automation; ignored under --background)")
    sp.set_defaults(func=cmd_type)

    sp = sub.add_parser("input-json", help="Send raw QEMU input events JSON array")
    sp.add_argument("events_json")
    sp.set_defaults(func=cmd_input_json)

    sp = sub.add_parser("insert-disc", help="Hot-mount ISO into media slot 0..3")
    sp.add_argument("path")
    sp.add_argument("--slot", type=int, choices=(0, 1, 2, 3), default=0)
    sp.set_defaults(func=cmd_insert_disc)

    sp = sub.add_parser("eject-disc", help="Eject ISO from media slot 0..3")
    sp.add_argument("--slot", type=int, choices=(0, 1, 2, 3), default=0)
    sp.set_defaults(func=cmd_eject_disc)

    sp = sub.add_parser("inspect", help="Read-only emulator hardware inspection")
    sp.add_argument("component", choices=INSPECT_COMPONENTS)
    sp.set_defaults(func=lambda a: cmd_simple_action(a, {"Action": "inspect-hardware", "Component": a.component}))

    sp = sub.add_parser("display-mode", help="Switch host view display mode")
    sp.add_argument("mode", choices=("space", "retina", "scaled"))
    sp.set_defaults(func=lambda a: cmd_simple_action(a, {"Action": "display-mode", "Mode": a.mode}))

    sp = sub.add_parser("display-state", help="Query display checkmarks/geometry")
    sp.set_defaults(func=lambda a: cmd_simple_action(a, {"Action": "display-state"}))

    sp = sub.add_parser("cursor-state", help="Query native cursor snapshot")
    sp.set_defaults(func=lambda a: cmd_simple_action(a, {"Action": "cursor-state"}))

    sp = sub.add_parser("guest-processes", help="List guest processes (read-only)")
    sp.set_defaults(func=lambda a: cmd_simple_action(a, {"Action": "guest-processes"}))

    sp = sub.add_parser("exec", help="Execute a guest program or Windows COM2 command via Channel A")
    sp.add_argument("--private-stdin-file", help="Path to file staged as 0600 Input.bin (POSIX QGA only)")
    sp.add_argument("--windows", action="store_true", help="Force Windows COM2 windows-exec action")
    sp.add_argument("--elevated", action="store_true", help="Run elevated via VAGGuestAgentService (Windows Dev Harness)")
    sp.add_argument("--cwd", default=None, help="Working directory inside Windows guest")
    sp.add_argument("--shell", action="store_true", help="Run Windows command via cmd.exe /c (default on Windows)")
    sp.add_argument("--no-shell", action="store_true", help="Run Windows executable directly without cmd.exe /c")
    sp.add_argument("--raw", action="store_true", help="Write guest Stdout/Stderr raw instead of JSON envelope")
    sp.add_argument("program", help="Guest executable path or Windows shell command")
    sp.add_argument("program_args", nargs=argparse.REMAINDER, help="Program arguments")
    sp.set_defaults(func=cmd_exec)

    sp = sub.add_parser("stage-http", help="Download a file inside Windows guest via COM2 WinHTTP + SHA-256")
    sp.add_argument("url", help="HTTP/HTTPS URL reachable from guest (e.g. http://10.0.2.2:18765/...)")
    sp.add_argument("dest", help="Absolute destination file path inside Windows guest")
    sp.add_argument("--sha256", default=None, help="Optional expected lowercase SHA-256 hex digest")
    sp.set_defaults(func=cmd_stage_http)

    sp = sub.add_parser("events", help="Query Windows Event Log entries over COM2 Dev Harness")
    sp.add_argument("--log", default="System", help="Event log name (default: System)")
    sp.add_argument("--max-count", type=int, default=20, help="Max events to return (1..100, default: 20)")
    sp.set_defaults(func=cmd_events)

    sp = sub.add_parser("install-driver", help="Install a Windows driver INF (+ optional cert) over COM2 Dev Harness")
    sp.add_argument("inf", help="Absolute path to driver .inf inside Windows guest")
    sp.add_argument("--cert", default=None, help="Optional .cer certificate path inside Windows guest")
    sp.add_argument("--no-elevated", action="store_true", help="Do not elevate via VAGGuestAgentService")
    sp.set_defaults(func=cmd_install_driver)

    sp = sub.add_parser("shutdown", help="Invoke clean app guest shutdown")
    sp.set_defaults(func=lambda a: cmd_simple_action(a, {"Action": "shutdown-vm"}))

    sp = sub.add_parser("force-stop", help="Force-stop VM (requires app dev flag)")
    sp.set_defaults(func=lambda a: cmd_simple_action(a, {"Action": "force-stop-vm"}))

    sp = sub.add_parser("wait-ready", help="Wait for Session.json and healthy status-probe")
    sp.add_argument("--poll-interval", type=float, default=0.5)
    sp.set_defaults(func=cmd_wait_ready)

    sp = sub.add_parser("logs", help="Read State/serial.log (legacy com1.log) or State/session.log")
    sp.add_argument("--vm-bundle", required=True, help="Path to *.vintelmac / VM bundle")
    sp.add_argument("--which", choices=("com1", "session"), default="com1")
    sp.add_argument("--tail", type=int, default=0)
    sp.set_defaults(func=cmd_logs)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except VagCtlError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
