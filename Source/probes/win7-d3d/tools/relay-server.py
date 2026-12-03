#!/usr/bin/env python3
"""Host-side HTTP relay, sandbox-safe file IPC, and VM log mirror for Windows 7.

QEMU user-mode networking routes guest traffic to 10.0.2.2 -> host localhost, so
win7-agent.ps1 connects to this daemon with no port forwarding or firewall setup.

Architecture (Channel B + Channel C):
  - Network daemon runs once (0.0.0.0:8765) and bridges HTTP <-> /tmp/vag-relay.
  - Host tools (win7-ctl.py) run purely via /tmp/vag-relay and /tmp/vagfiles,
    requiring no network access and working cleanly inside a sandboxed shell.
  - Optional --mirror-vm-logs mirrors <VM>/State/{com1.log,session.log} into
    /tmp/vag-relay/logs/ so host kernel/Neptune logs are also readable in sandbox.

HTTP endpoints (guest-facing on 10.0.2.2:8765):
  GET  /a.ps1               serves win7-agent.ps1
  GET  /install.ps1         serves install-win7-agent.ps1
  GET  /f/<name>            serves /tmp/vagfiles/<name>
  GET  /pkg/<pkg>/<name>    serves /tmp/vagfiles/pkg/<pkg>/<name>
  GET  /cmd[?v=2]           polls next queued job; updates status.json heartbeat
  POST /hello               registers guest agent metadata (pid, user, elevated, boot_id)
  POST /out?job=ID[&rc=N&ms=M]  uploads job stdout/stderr + exit code
  POST /up?name=<f>         uploads a guest file into /tmp/vagfiles/up/<f>
  GET  /ping                returns "ok"
  GET  /status              returns current status.json (with online/age_s)
  POST /push                legacy HTTP job submission (also supported via inbox/)
  GET  /result?id=ID        legacy HTTP result fetch (also written to outbox/)
"""
from __future__ import annotations

import argparse
import base64
import http.server
import json
import os
from pathlib import Path
import queue
import shutil
import socketserver
import sys
import threading
import time
import urllib.parse
import uuid


SCRIPT_DIR = Path(__file__).resolve().parent
AGENT_PATH = SCRIPT_DIR / "win7-agent.ps1"
INSTALLER_PATH = SCRIPT_DIR / "install-win7-agent.ps1"


class RelayState:
    def __init__(self, state_dir: Path, share_dir: Path, vm_logs_dir: Path | None):
        self.state_dir = state_dir
        self.inbox_dir = state_dir / "inbox"
        self.pending_dir = state_dir / "pending"
        self.outbox_dir = state_dir / "outbox"
        self.logs_dir = state_dir / "logs"
        self.status_path = state_dir / "status.json"

        self.share_dir = share_dir
        self.pkg_dir = share_dir / "pkg"
        self.up_dir = share_dir / "up"
        self.legacy_out_dir = Path("/tmp/vag-out")
        self.vm_logs_dir = vm_logs_dir

        for d in (
            self.state_dir,
            self.inbox_dir,
            self.pending_dir,
            self.outbox_dir,
            self.logs_dir,
            self.share_dir,
            self.pkg_dir,
            self.up_dir,
            self.legacy_out_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)

        self.jobs: "queue.Queue[dict]" = queue.Queue()
        self.lock = threading.Lock()
        self.meta: dict = {
            "relay_pid": os.getpid(),
            "relay_started_ts": time.time(),
            "last_poll_ts": 0.0,
            "last_hello_ts": 0.0,
            "agent_pid": None,
            "agent_version": None,
            "user": None,
            "host": None,
            "elevated": None,
            "boot_id": None,
            "ps_version": None,
            "driver_ver": None,
            "vm_logs_dir": str(vm_logs_dir) if vm_logs_dir else None,
        }
        self._write_status_locked()

    def _atomic_write_json(self, path: Path, payload: dict) -> None:
        tmp = path.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
        tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, path)

    def _write_status_locked(self) -> None:
        now = time.time()
        last_poll = float(self.meta.get("last_poll_ts") or 0.0)
        age = (now - last_poll) if last_poll > 0 else None
        snapshot = dict(self.meta)
        snapshot["updated_ts"] = now
        snapshot["age_s"] = round(age, 2) if age is not None else None
        snapshot["online"] = bool(age is not None and age < 6.0)
        self._atomic_write_json(self.status_path, snapshot)

    def snapshot_status(self) -> dict:
        with self.lock:
            self._write_status_locked()
            return json.loads(self.status_path.read_text(encoding="utf-8"))

    def record_poll(self, agent_ver: str | None = None) -> None:
        with self.lock:
            self.meta["last_poll_ts"] = time.time()
            if agent_ver and not self.meta.get("agent_version"):
                self.meta["agent_version"] = agent_ver
            self._write_status_locked()

    def record_hello(self, raw_body: bytes) -> None:
        text = raw_body.decode("utf-8", errors="replace").strip()
        parsed: dict[str, str] = {}
        if text.startswith("{"):
            try:
                parsed = json.loads(text)
            except Exception:
                parsed = {}
        else:
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                if "=" in line and " " not in line.split("=", 1)[0]:
                    k, v = line.split("=", 1)
                    parsed[k.strip()] = v.strip()
                else:
                    # Legacy single-line format: "agent pid=123 user=Foo host=Bar ps=2.0"
                    for tok in line.split():
                        if "=" in tok:
                            k, v = tok.split("=", 1)
                            parsed[k.strip()] = v.strip()

        with self.lock:
            now = time.time()
            self.meta["last_hello_ts"] = now
            self.meta["last_poll_ts"] = now
            if "pid" in parsed:
                self.meta["agent_pid"] = parsed["pid"]
            if "ver" in parsed:
                self.meta["agent_version"] = parsed["ver"]
            elif not self.meta.get("agent_version"):
                self.meta["agent_version"] = "1"
            if "user" in parsed:
                self.meta["user"] = parsed["user"]
            if "host" in parsed:
                self.meta["host"] = parsed["host"]
            if "elevated" in parsed:
                self.meta["elevated"] = str(parsed["elevated"]).lower() in ("true", "1", "yes")
            if "boot_id" in parsed:
                self.meta["boot_id"] = parsed["boot_id"]
            if "ps" in parsed:
                self.meta["ps_version"] = parsed["ps"]
            if "driver" in parsed:
                self.meta["driver_ver"] = parsed["driver"]
            self._write_status_locked()

    def enqueue_job(self, job: dict) -> str:
        jid = str(job.get("id") or uuid.uuid4().hex[:12])
        job["id"] = jid
        job.setdefault("kind", "cmd")
        job.setdefault("payload", "")
        job.setdefault("queued_ts", time.time())
        self._atomic_write_json(self.pending_dir / f"{jid}.json", job)
        self.jobs.put(job)
        return jid

    def next_job(self) -> dict | None:
        try:
            return self.jobs.get_nowait()
        except queue.Empty:
            return None

    def complete_job(self, jid: str, output: bytes, rc: int | None, duration_ms: int | None) -> None:
        text = output.decode("utf-8", errors="replace")
        pending_file = self.pending_dir / f"{jid}.json"
        meta = {}
        if pending_file.exists():
            try:
                meta = json.loads(pending_file.read_text(encoding="utf-8"))
            except Exception:
                meta = {}
            pending_file.unlink(missing_ok=True)

        result = {
            "id": jid,
            "kind": meta.get("kind", "cmd"),
            "exit_code": rc if rc is not None else 0,
            "duration_ms": duration_ms,
            "completed_ts": time.time(),
            "output": text,
            "bytes": len(output),
        }
        self._atomic_write_json(self.outbox_dir / f"{jid}.json", result)
        (self.legacy_out_dir / f"{jid}.txt").write_bytes(output)

    def poll_inbox_loop(self) -> None:
        while True:
            try:
                entries = sorted(self.inbox_dir.glob("*.json"))
                for fp in entries:
                    try:
                        data = json.loads(fp.read_text(encoding="utf-8"))
                    except Exception:
                        continue
                    fp.unlink(missing_ok=True)
                    jid = self.enqueue_job(data)
                    print(
                        f"[inbox] {jid} kind={data.get('kind', 'cmd')}: "
                        f"{str(data.get('payload', ''))[:100]}",
                        flush=True,
                    )
            except Exception as exc:
                print(f"[inbox-err] {exc}", flush=True)
            time.sleep(0.05)

    def mirror_logs_loop(self) -> None:
        if not self.vm_logs_dir:
            return
        offsets: dict[str, tuple[int, int]] = {}  # name -> (inode, offset)
        targets = ("com1.log", "session.log")
        while True:
            try:
                for name in targets:
                    src = self.vm_logs_dir / name
                    dst = self.logs_dir / name
                    if not src.is_file():
                        continue
                    st = src.stat()
                    prev_ino, prev_off = offsets.get(name, (-1, 0))
                    if st.st_ino != prev_ino or st.st_size < prev_off:
                        # File recreated/truncated (new VM boot) -> copy fresh
                        shutil.copyfile(src, dst)
                        offsets[name] = (st.st_ino, dst.stat().st_size)
                    elif st.st_size > prev_off:
                        with src.open("rb") as sf, dst.open("ab") as df:
                            sf.seek(prev_off)
                            chunk = sf.read()
                            if chunk:
                                df.write(chunk)
                                offsets[name] = (st.st_ino, prev_off + len(chunk))
            except Exception as exc:
                print(f"[log-mirror-err] {exc}", flush=True)
            time.sleep(0.25)


def make_handler(state: RelayState):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _send(self, code: int, body, ctype: str = "text/plain; charset=utf-8") -> None:
            data = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _safe_child(self, root: Path, rel: str) -> Path | None:
            cand = (root / rel).resolve()
            try:
                cand.relative_to(root.resolve())
                return cand
            except ValueError:
                return None

        def do_GET(self):
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/a.ps1":
                self._send(200, AGENT_PATH.read_bytes())
            elif path == "/install.ps1":
                self._send(200, INSTALLER_PATH.read_bytes())
            elif path == "/ping":
                self._send(200, "ok")
            elif path == "/status":
                self._send(
                    200,
                    json.dumps(state.snapshot_status(), indent=2),
                    "application/json; charset=utf-8",
                )
            elif path.startswith("/f/"):
                name = os.path.basename(urllib.parse.unquote(path[3:]))
                fp = state.share_dir / name if name else None
                if fp and fp.is_file():
                    self._send(200, fp.read_bytes(), "application/octet-stream")
                else:
                    self._send(404, "no file")
            elif path.startswith("/pkg/"):
                rel = urllib.parse.unquote(path[5:]).lstrip("/")
                fp = self._safe_child(state.pkg_dir, rel)
                if fp and fp.is_file():
                    self._send(200, fp.read_bytes(), "application/octet-stream")
                else:
                    self._send(404, "no pkg file")
            elif path == "/cmd":
                ver = (qs.get("v") or ["1"])[0]
                state.record_poll(ver)
                job = state.next_job()
                if not job:
                    self._send(200, "")
                    return
                payload = str(job.get("payload", ""))
                blob = base64.b64encode(payload.encode("utf-8")).decode("ascii")
                if ver == "2":
                    kind = str(job.get("kind", "cmd"))
                    self._send(200, f"JOB2 {job['id']} {kind} {blob}")
                else:
                    self._send(200, f"JOB {job['id']} {blob}")
            elif path == "/result":
                jid = (qs.get("id") or [""])[0]
                fp = state.outbox_dir / f"{jid}.json"
                if jid and fp.is_file():
                    res = json.loads(fp.read_text(encoding="utf-8"))
                    self._send(200, res.get("output", ""))
                else:
                    self._send(204, b"")
            else:
                self._send(404, "no")

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/push":
                cmd = body.decode("utf-8", errors="replace")
                jid = state.enqueue_job({"kind": "cmd", "payload": cmd})
                print(f"[push] {jid}: {cmd[:100]}", flush=True)
                self._send(200, jid)
            elif path == "/out":
                jid = os.path.basename((qs.get("job") or ["unknown"])[0])
                rc_s = (qs.get("rc") or [None])[0]
                ms_s = (qs.get("ms") or [None])[0]
                rc = int(rc_s) if rc_s is not None and rc_s.lstrip("-").isdigit() else None
                ms = int(ms_s) if ms_s is not None and ms_s.isdigit() else None
                state.complete_job(jid, body, rc, ms)
                print(f"[out] {jid} rc={rc} ms={ms} bytes={len(body)}", flush=True)
                self._send(200, "ok")
            elif path == "/up":
                name = os.path.basename(urllib.parse.unquote((qs.get("name") or ["upload.bin"])[0]))
                if not name:
                    name = "upload.bin"
                dst = state.up_dir / name
                dst.write_bytes(body)
                print(f"[up] {name} {len(body)} bytes", flush=True)
                self._send(200, "ok")
            elif path == "/hello":
                state.record_hello(body)
                print(f"[hello] {body.decode('utf-8', errors='replace').strip()}", flush=True)
                self._send(200, "hi")
            else:
                self._send(404, "no")

    return Handler


class ReusableThreadingTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("legacy_port", nargs="?", type=int, help="Optional positional port")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--state-dir", type=Path, default=Path("/tmp/vag-relay"))
    parser.add_argument("--share-dir", type=Path, default=Path("/tmp/vagfiles"))
    parser.add_argument(
        "--mirror-vm-logs",
        type=Path,
        default=None,
        help="Path to <Win7VM>/State directory containing com1.log and session.log",
    )
    args = parser.parse_args()
    port = args.legacy_port if args.legacy_port is not None else args.port

    vm_logs = args.mirror_vm_logs.expanduser() if args.mirror_vm_logs else None
    state = RelayState(args.state_dir, args.share_dir, vm_logs)

    threading.Thread(target=state.poll_inbox_loop, daemon=True).start()
    if vm_logs:
        threading.Thread(target=state.mirror_logs_loop, daemon=True).start()

    httpd = ReusableThreadingTCPServer(("0.0.0.0", port), make_handler(state))
    print(
        f"relay listening on 0.0.0.0:{port} state={args.state_dir} "
        f"share={args.share_dir} mirror={vm_logs}",
        flush=True,
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
