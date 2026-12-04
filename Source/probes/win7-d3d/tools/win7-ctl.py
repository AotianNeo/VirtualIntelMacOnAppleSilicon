#!/usr/bin/env python3
"""Unified 3-channel automation & verification CLI for the Windows 7 test VM.

All commands communicate strictly via local files under /tmp/vag-diag (Channel A),
/tmp/vag-relay (Channel B & C), and /tmp/vagfiles (file staging) so day-to-day
execution works inside a standard network-isolated sandbox.

Channels:
  A. Host App Diagnostics (/tmp/vag-diag)  -> screenshots, USB HID input, power
  B. Relay File IPC (/tmp/vag-relay)       -> heartbeat, exec, pkg install, upload
  C. Mirrored Logs (/tmp/vag-relay/logs)   -> com1.log & session.log deltas + collect
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time
import uuid


SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[3]
APP_CMD_SCRIPT = REPO_ROOT / "Source/scripts/app-guest-command.py"

DEFAULT_DIAG_DIR = Path("/tmp/vag-diag")
DEFAULT_RELAY_DIR = Path("/tmp/vag-relay")
DEFAULT_SHARE_DIR = Path("/tmp/vagfiles")


# QEMU QKeyCode mapping for ASCII typing and friendly shortcuts.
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


def qkey_event(qcode: str, down: bool) -> dict:
    return {"type": "key", "data": {"down": down, "key": {"type": "qcode", "data": qcode}}}


def run_app_diag(diag_dir: Path, *args: str) -> dict:
    if not (diag_dir / "Session.json").is_file():
        raise RuntimeError(
            f"Channel A unavailable: {diag_dir / 'Session.json'} not found. "
            "Launch Virtual Aero Glass.app with --open-vm <vm> --guest-diagnostics /tmp/vag-diag."
        )
    proc = subprocess.run(
        [sys.executable, str(APP_CMD_SCRIPT), str(diag_dir), *args],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout or f"app-guest-command failed rc={proc.returncode}").strip())
    return json.loads(proc.stdout)


def png_dimensions(path: Path) -> tuple[int, int] | None:
    data = path.read_bytes()
    if len(data) >= 24 and data[:8] == b"\x89PNG\r\n\x1a\n":
        w, h = struct.unpack(">II", data[16:24])
        return w, h
    return None


def read_relay_status(relay_dir: Path) -> dict | None:
    fp = relay_dir / "status.json"
    if not fp.is_file():
        return None
    try:
        data = json.loads(fp.read_text(encoding="utf-8"))
    except Exception:
        return None
    now = time.time()
    last_poll = float(data.get("last_poll_ts") or 0.0)
    age = (now - last_poll) if last_poll > 0 else None
    data["age_s"] = round(age, 2) if age is not None else None
    data["online"] = bool(age is not None and age < 6.0)
    return data


def submit_relay_job(
    relay_dir: Path,
    kind: str,
    payload: str,
    timeout: float,
    force: bool = False,
) -> dict:
    st = read_relay_status(relay_dir)
    if not st:
        raise RuntimeError(
            f"Channel B unavailable: {relay_dir / 'status.json'} not found. "
            "Start relay-server.py daemon first."
        )
    if not force and not st.get("online"):
        raise RuntimeError(
            f"Guest agent is OFFLINE (last poll age={st.get('age_s')}s, boot_id={st.get('boot_id')}). "
            "Refusing to blind-poll; run `win7-ctl.py screenshot` to inspect the VM screen."
        )

    jid = uuid.uuid4().hex[:12]
    inbox = relay_dir / "inbox"
    outbox = relay_dir / "outbox"
    inbox.mkdir(parents=True, exist_ok=True)
    outbox.mkdir(parents=True, exist_ok=True)

    job_doc = {"id": jid, "kind": kind, "payload": payload, "queued_ts": time.time()}
    tmp = inbox / f".{jid}.tmp"
    tmp.write_text(json.dumps(job_doc), encoding="utf-8")
    os.replace(tmp, inbox / f"{jid}.json")

    out_fp = outbox / f"{jid}.json"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if out_fp.is_file():
            res = json.loads(out_fp.read_text(encoding="utf-8"))
            return res
        time.sleep(0.15)
    raise TimeoutError(
        f"Job {jid} ({kind}) timed out after {timeout}s without reply. "
        "Do NOT blindly re-issue; check `win7-ctl.py status` and `win7-ctl.py screenshot`."
    )


def send_input_batches(diag_dir: Path, events: list[dict], batch_delay: float = 0.06) -> None:
    # VIMSession.m caps each Action="input" request at 64 events.
    max_batch = 48
    for idx in range(0, len(events), max_batch):
        chunk = events[idx : idx + max_batch]
        run_app_diag(diag_dir, "--input-json", json.dumps(chunk))
        if idx + max_batch < len(events):
            time.sleep(batch_delay)


def parse_key_combo_split(combo: str) -> tuple[list[dict], list[dict]]:
    parts = [p.strip().lower() for p in combo.split("+") if p.strip()]
    if not parts:
        raise ValueError(f"Empty key combo: {combo!r}")
    qcodes = []
    for p in parts:
        if p in MODIFIER_ALIASES:
            qcodes.append(MODIFIER_ALIASES[p])
        elif p in KEY_ALIASES:
            qcodes.append(KEY_ALIASES[p])
        elif len(p) == 1 and p.isalnum():
            qcodes.append(p)
        elif p.startswith("f") and p[1:].isdigit() and 1 <= int(p[1:]) <= 12:
            qcodes.append(p)
        else:
            qcodes.append(p)
    downs = [qkey_event(q, True) for q in qcodes]
    ups = [qkey_event(q, False) for q in reversed(qcodes)]
    return downs, ups


def parse_key_combo(combo: str) -> list[dict]:
    downs, ups = parse_key_combo_split(combo)
    return downs + ups


def text_to_key_steps(text: str) -> list[tuple[list[dict], list[dict]]]:
    steps: list[tuple[list[dict], list[dict]]] = []
    for ch in text:
        if "a" <= ch <= "z" or "0" <= ch <= "9":
            qcode, shifted = ch, False
        elif "A" <= ch <= "Z":
            qcode, shifted = ch.lower(), True
        elif ch in ASCII_TO_QCODE:
            qcode, shifted = ASCII_TO_QCODE[ch]
        else:
            raise ValueError(f"Unsupported character for QMP typing: {ch!r}")
        if shifted:
            steps.append(([qkey_event("shift", True), qkey_event(qcode, True)],
                          [qkey_event(qcode, False), qkey_event("shift", False)]))
        else:
            steps.append(([qkey_event(qcode, True)], [qkey_event(qcode, False)]))
    return steps


def text_to_events(text: str) -> list[dict]:
    events: list[dict] = []
    for downs, ups in text_to_key_steps(text):
        events.extend(downs)
        events.extend(ups)
    return events


def read_log_delta(relay_dir: Path, which: str, since_mark: bool, tail: int | None) -> str:
    log_fp = relay_dir / "logs" / f"{which}.log"
    if not log_fp.is_file():
        return f"<missing {log_fp}>"
    data = log_fp.read_bytes()
    if since_mark:
        marks_fp = relay_dir / "logs" / ".marks.json"
        if marks_fp.is_file():
            marks = json.loads(marks_fp.read_text(encoding="utf-8"))
            off = int(marks.get(which, 0))
            if 0 <= off <= len(data):
                data = data[off:]
    text = data.decode("utf-8", errors="replace")
    if tail is not None:
        lines = text.splitlines()
        text = "\n".join(lines[-tail:])
    return text


def cmd_status(args) -> int:
    session_fp = args.diag_dir / "Session.json"
    ch_a = {"available": session_fp.is_file()}
    if session_fp.is_file():
        try:
            ch_a["session"] = json.loads(session_fp.read_text(encoding="utf-8")).get("Session")
        except Exception:
            ch_a["session"] = None

    ch_b = read_relay_status(args.relay_dir) or {"available": False, "online": False}
    logs = {}
    for name in ("com1.log", "session.log"):
        fp = args.relay_dir / "logs" / name
        logs[name] = fp.stat().st_size if fp.is_file() else None

    out = {"channel_a": ch_a, "channel_b": ch_b, "channel_c_logs": logs}
    print(json.dumps(out, indent=2))
    return 0


def cmd_screenshot(args) -> int:
    res = run_app_diag(args.diag_dir, "--capture")
    if not res.get("Captured"):
        print(json.dumps(res, indent=2), file=sys.stderr)
        return 1
    src = args.diag_dir / "Frame.png"
    dst = Path(args.out) if args.out else src
    if dst.resolve() != src.resolve():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
    dims = png_dimensions(dst)
    print(
        json.dumps(
            {
                "path": str(dst.resolve()),
                "bytes": dst.stat().st_size,
                "width": dims[0] if dims else None,
                "height": dims[1] if dims else None,
            },
            indent=2,
        )
    )
    return 0


def cmd_display_state(args) -> int:
    print(json.dumps(run_app_diag(args.diag_dir, "--display-state"), indent=2))
    return 0


def cmd_click(args) -> int:
    if args.res:
        w_s, h_s = args.res.lower().split("x", 1)
        w, h = int(w_s), int(h_s)
    else:
        ds = run_app_diag(args.diag_dir, "--display-state")
        frame = ds.get("Frame") or {}
        w = int(frame.get("PixelWidth") or 1280)
        h = int(frame.get("PixelHeight") or 800)

    nx = max(0, min(32767, round(args.x * 32767.0 / max(1, w))))
    ny = max(0, min(32767, round(args.y * 32767.0 / max(1, h))))
    btn = args.button

    move = [
        {"type": "abs", "data": {"axis": "x", "value": nx}},
        {"type": "abs", "data": {"axis": "y", "value": ny}},
    ]
    clicks = 2 if args.double else 1
    for i in range(clicks):
        run_app_diag(args.diag_dir, "--input-json", json.dumps(move))
        time.sleep(0.04)
        run_app_diag(
            args.diag_dir,
            "--input-json",
            json.dumps([{"type": "btn", "data": {"button": btn, "down": True}}]),
        )
        time.sleep(0.05)
        run_app_diag(
            args.diag_dir,
            "--input-json",
            json.dumps([{"type": "btn", "data": {"button": btn, "down": False}}]),
        )
        if i + 1 < clicks:
            time.sleep(0.08)

    print(
        json.dumps(
            {"clicked": [args.x, args.y], "res": [w, h], "norm": [nx, ny], "button": btn, "clicks": clicks},
            indent=2,
        )
    )
    return 0


def cmd_key(args) -> int:
    for combo in args.combos:
        downs, ups = parse_key_combo_split(combo)
        # USB HID keyboards are polled by the guest; down and up must arrive
        # in separate QMP batches so the guest observes the pressed state.
        run_app_diag(args.diag_dir, "--input-json", json.dumps(downs))
        time.sleep(0.05)
        run_app_diag(args.diag_dir, "--input-json", json.dumps(ups))
        time.sleep(0.05)
    print(json.dumps({"sent_keys": args.combos}, indent=2))
    return 0


def cmd_type(args) -> int:
    steps = text_to_key_steps(args.text)
    if args.enter:
        steps.append(parse_key_combo_split("ret"))
    for downs, ups in steps:
        run_app_diag(args.diag_dir, "--input-json", json.dumps(downs))
        run_app_diag(args.diag_dir, "--input-json", json.dumps(ups))
    print(json.dumps({"typed_chars": len(args.text), "steps": len(steps), "enter": args.enter}, indent=2))
    return 0


def cmd_exec(args) -> int:
    kind = "ps" if args.ps else "cmd"
    res = submit_relay_job(args.relay_dir, kind, args.command, args.timeout, force=args.force)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        out = res.get("output", "")
        if out:
            sys.stdout.write(out)
            if not out.endswith("\n"):
                sys.stdout.write("\n")
        print(
            f"[win7-ctl] job={res['id']} rc={res.get('exit_code')} ms={res.get('duration_ms')}",
            file=sys.stderr,
        )
    return int(res.get("exit_code") or 0)


def cmd_push_file(args) -> int:
    src = Path(args.local_path)
    if not src.is_file():
        raise FileNotFoundError(src)
    name = args.name or src.name
    dst = args.share_dir / name
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dst)
    print(json.dumps({"staged": str(dst), "url_path": f"/f/{name}", "bytes": dst.stat().st_size}, indent=2))
    return 0


def cmd_stage_pkg(args) -> int:
    src_dir = Path(args.pkg_dir)
    if not src_dir.is_dir():
        raise FileNotFoundError(src_dir)
    pkg_name = args.name or src_dir.name
    dst_dir = args.share_dir / "pkg" / pkg_name
    if dst_dir.exists():
        shutil.rmtree(dst_dir)
    dst_dir.mkdir(parents=True, exist_ok=True)
    files = []
    for item in sorted(src_dir.iterdir()):
        if item.is_file() and not item.name.startswith("."):
            shutil.copyfile(item, dst_dir / item.name)
            files.append(item.name)
    (dst_dir / "manifest.txt").write_text("\n".join(files) + "\n", encoding="utf-8")
    print(json.dumps({"pkg": pkg_name, "dir": str(dst_dir), "files": files}, indent=2))
    return 0


def cmd_install_pkg(args) -> int:
    res = submit_relay_job(args.relay_dir, "install_pkg", args.pkg_name, args.timeout, force=args.force)
    sys.stdout.write(res.get("output", ""))
    if not res.get("output", "").endswith("\n"):
        sys.stdout.write("\n")
    return int(res.get("exit_code") or 0)


def cmd_pull_file(args) -> int:
    dst_path = None
    if args.name and (os.sep in args.name or "/" in args.name):
        dst_path = Path(args.name)
        rname = dst_path.name
    else:
        rname = args.name or os.path.basename(args.guest_path.replace("\\", "/"))
    payload = f"{args.guest_path}|{rname}"
    res = submit_relay_job(args.relay_dir, "upload", payload, args.timeout, force=args.force)
    local_fp = args.share_dir / "up" / rname
    out_fp = local_fp
    if dst_path is not None and local_fp.is_file():
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(local_fp, dst_path)
        out_fp = dst_path
    print(
        json.dumps(
            {
                "exit_code": res.get("exit_code"),
                "output": res.get("output", "").strip(),
                "local_path": str(out_fp),
                "exists": out_fp.is_file(),
                "bytes": out_fp.stat().st_size if out_fp.is_file() else 0,
            },
            indent=2,
        )
    )
    return int(res.get("exit_code") or 0)


def cmd_wait_agent(args) -> int:
    deadline = time.monotonic() + args.timeout
    while time.monotonic() < deadline:
        st = read_relay_status(args.relay_dir)
        if st and st.get("online"):
            if not args.after_boot_id or st.get("boot_id") != args.after_boot_id:
                print(json.dumps(st, indent=2))
                return 0
        time.sleep(1.0)
    print(json.dumps({"error": "timeout waiting for guest agent", "status": read_relay_status(args.relay_dir)}, indent=2), file=sys.stderr)
    return 1


def cmd_mark_logs(args) -> int:
    logs_dir = args.relay_dir / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    marks = {}
    for which in ("com1", "session"):
        fp = logs_dir / f"{which}.log"
        marks[which] = fp.stat().st_size if fp.is_file() else 0
    (logs_dir / ".marks.json").write_text(json.dumps(marks, indent=2), encoding="utf-8")
    print(json.dumps({"marked": marks}, indent=2))
    return 0


def cmd_logs(args) -> int:
    print(read_log_delta(args.relay_dir, args.which, args.since_mark, args.tail))
    return 0


def cmd_collect(args) -> int:
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    summary: dict = {"dir": str(out_dir.resolve()), "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z")}

    # Channel A: screenshot + display-state
    try:
        cap = run_app_diag(args.diag_dir, "--capture")
        if cap.get("Captured"):
            shutil.copyfile(args.diag_dir / "Frame.png", out_dir / "Frame.png")
            dims = png_dimensions(out_dir / "Frame.png")
            summary["screenshot"] = {"path": str((out_dir / "Frame.png").resolve()), "dims": dims}
        ds = run_app_diag(args.diag_dir, "--display-state")
        (out_dir / "display-state.json").write_text(json.dumps(ds, indent=2), encoding="utf-8")
        summary["display_state"] = True
    except Exception as exc:
        summary["channel_a_error"] = str(exc)

    # Channel C: mirrored host logs
    for which in ("com1", "session"):
        txt = read_log_delta(args.relay_dir, which, since_mark=args.since_mark, tail=None)
        (out_dir / f"{which}.log").write_text(txt, encoding="utf-8")
        summary[f"{which}_bytes"] = len(txt.encode("utf-8"))

    # Channel B: guest diagnostics (if online)
    st = read_relay_status(args.relay_dir)
    summary["relay_status"] = st
    if st and st.get("online"):
        guest_probes = [
            ("sysinfo.txt", "sysinfo", ""),
            (
                "dwm-events.txt",
                "ps",
                "Get-EventLog -LogName Application -Newest 30 | Where-Object { $_.Source -match 'Desktop Window Manager|Application Error|WinSAT' } | Format-List TimeGenerated,Source,EventID,Message | Out-String",
            ),
            (
                "winsat-reg.txt",
                "ps",
                "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\WinSAT' -ErrorAction SilentlyContinue | Format-List | Out-String; Get-WmiObject Win32_WinSAT -ErrorAction SilentlyContinue | Format-List | Out-String",
            ),
        ]
        for fname, kind, payload in guest_probes:
            try:
                res = submit_relay_job(args.relay_dir, kind, payload, timeout=30)
                (out_dir / fname).write_text(res.get("output", ""), encoding="utf-8")
                summary[fname] = {"rc": res.get("exit_code"), "bytes": res.get("bytes")}
            except Exception as exc:
                summary[fname] = {"error": str(exc)}

        if args.with_d3dprobe:
            try:
                res = submit_relay_job(args.relay_dir, "cmd", r"if exist C:\vag\d3dprobe.exe C:\vag\d3dprobe.exe all", timeout=60)
                (out_dir / "d3dprobe.txt").write_text(res.get("output", ""), encoding="utf-8")
                summary["d3dprobe.txt"] = {"rc": res.get("exit_code"), "bytes": res.get("bytes")}
            except Exception as exc:
                summary["d3dprobe.txt"] = {"error": str(exc)}

    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--diag-dir", type=Path, default=DEFAULT_DIAG_DIR)
    parser.add_argument("--relay-dir", type=Path, default=DEFAULT_RELAY_DIR)
    parser.add_argument("--share-dir", type=Path, default=DEFAULT_SHARE_DIR)

    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status").set_defaults(func=cmd_status)

    p = sub.add_parser("screenshot")
    p.add_argument("--out", help="Optional output PNG path")
    p.set_defaults(func=cmd_screenshot)

    sub.add_parser("display-state").set_defaults(func=cmd_display_state)

    p = sub.add_parser("click")
    p.add_argument("x", type=int)
    p.add_argument("y", type=int)
    p.add_argument("--res", help="Guest resolution WxH (auto-detected via display-state if omitted)")
    p.add_argument("--button", choices=("left", "right", "middle"), default="left")
    p.add_argument("--double", action="store_true")
    p.set_defaults(func=cmd_click)

    p = sub.add_parser("key")
    p.add_argument("combos", nargs="+")
    p.set_defaults(func=cmd_key)

    p = sub.add_parser("type")
    p.add_argument("text")
    p.add_argument("--enter", action="store_true")
    p.set_defaults(func=cmd_type)

    sub.add_parser("shutdown").set_defaults(func=lambda a: (print(json.dumps(run_app_diag(a.diag_dir, "--shutdown"), indent=2)) or 0))
    sub.add_parser("force-stop").set_defaults(func=lambda a: (print(json.dumps(run_app_diag(a.diag_dir, "--force-stop"), indent=2)) or 0))

    p = sub.add_parser("insert-disc")
    p.add_argument("path")
    p.add_argument("--slot", type=int, default=0)
    p.set_defaults(func=lambda a: (print(json.dumps(run_app_diag(a.diag_dir, "--insert-disc", a.path, str(a.slot)), indent=2)) or 0))

    p = sub.add_parser("eject-disc")
    p.add_argument("--slot", type=int, default=0)
    p.set_defaults(func=lambda a: (print(json.dumps(run_app_diag(a.diag_dir, "--eject-disc", str(a.slot)), indent=2)) or 0))

    p = sub.add_parser("inspect")
    p.add_argument("component")
    p.set_defaults(func=lambda a: (print(json.dumps(run_app_diag(a.diag_dir, "--inspect", a.component), indent=2)) or 0))

    p = sub.add_parser("exec")
    p.add_argument("command")
    p.add_argument("--ps", action="store_true", help="Run payload as PowerShell script instead of cmd /c")
    p.add_argument("--timeout", type=float, default=30.0)
    p.add_argument("--force", action="store_true", help="Queue even if heartbeat appears stale")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_exec)

    p = sub.add_parser("ping")
    p.add_argument("--timeout", type=float, default=15.0)
    p.set_defaults(func=lambda a: (print(json.dumps(submit_relay_job(a.relay_dir, "ping", "", a.timeout), indent=2)) or 0))

    p = sub.add_parser("sysinfo")
    p.add_argument("--timeout", type=float, default=20.0)
    p.set_defaults(func=lambda a: (sys.stdout.write(submit_relay_job(a.relay_dir, "sysinfo", "", a.timeout).get("output", "")) or 0))

    p = sub.add_parser("push-file")
    p.add_argument("local_path")
    p.add_argument("name", nargs="?")
    p.set_defaults(func=cmd_push_file)

    p = sub.add_parser("stage-pkg")
    p.add_argument("pkg_dir")
    p.add_argument("name", nargs="?")
    p.set_defaults(func=cmd_stage_pkg)

    p = sub.add_parser("install-pkg")
    p.add_argument("pkg_name")
    p.add_argument("--timeout", type=float, default=90.0)
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_install_pkg)

    p = sub.add_parser("pull-file")
    p.add_argument("guest_path")
    p.add_argument("name", nargs="?")
    p.add_argument("--timeout", type=float, default=30.0)
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_pull_file)

    p = sub.add_parser("wait-agent")
    p.add_argument("--after-boot-id")
    p.add_argument("--timeout", type=float, default=120.0)
    p.set_defaults(func=cmd_wait_agent)

    sub.add_parser("mark-logs").set_defaults(func=cmd_mark_logs)

    p = sub.add_parser("logs")
    p.add_argument("--which", choices=("com1", "session"), default="com1")
    p.add_argument("--since-mark", action="store_true")
    p.add_argument("--tail", type=int)
    p.set_defaults(func=cmd_logs)

    p = sub.add_parser("collect")
    p.add_argument("out_dir")
    p.add_argument("--since-mark", action="store_true")
    p.add_argument("--with-d3dprobe", action="store_true")
    p.set_defaults(func=cmd_collect)

    args = parser.parse_args()
    try:
        return int(args.func(args))
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
