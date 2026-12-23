"""Shared helpers of the stand programs, version 3.1 (standard library only).

Modes
* A node, a client and the coordinator serve exactly one measurement mode, given at launch.
  MODES maps the mode name to its load window; every record of every journal carries the field
  'mode', so records of the controls (window 3500 ms) and of the wire56 exchange (window 3300 ms)
  can never be mixed.

Clocks
* Every journal starts with a 'start' record that carries time.get_clock_info for the
  monotonic, perf_counter and time clocks of the writing process together with the Python version
  and platform.
* Every record carries perf_ns (time.perf_counter_ns), mono_ns (time.monotonic_ns) and
  wall_utc_ns (time.time_ns), all taken under the journal lock at recording time.
* An interval is the difference of two readings of ONE clock of ONE process (one clock_id);
  readings of different processes are never subtracted or compared, and perf_ns, mono_ns and
  wall_utc_ns are never mixed.  The task time of the recipient is measured on its monotonic clock
  (mono_ns, as in the open confirmation open_mono_ns); request latencies and the load window of
  the meter on its perf_counter clock.

Journal
* One JSONL file per process start, created exclusively, every line flushed and fsync'ed before
  write() returns.  seq numbers the lines of one process from 1 without gaps.

Network
* Line-JSON over TCP (UTF-8, LF): one request line, one reply line per connection.  Addresses are
  given at launch (command line or environment); nothing about addresses is written to any journal.

Placement (version 3.1)
* Every node is started with a host label (--host-label or STAND_HOST_LABEL): a short name of
  the host such as INTERNAL or DMZ, never an address.  The label is written in the node's start
  record and returned by 'hello'.  A local run on one computer uses the label 'loopback' for all
  processes; a remote run declares the label of every role at launch (--placement or
  STAND_PLACEMENT) and the coordinator refuses to measure if a node reports another label.  The
  evidence kind of the recount is built from the mode and this declaration.

Boundaries (version 3.3, Codex message 38)
* Before block_end the coordinator asks the recipient, the meter and the test service for the
  boundary of their journal in that block ('cut' with run_id, block and a fresh cut_id).  The node
  writes one 'cut' record on its own clock and answers with that record's seq.  The coordinator
  records the answer ('cut_ack'); a client reports the seq of its last record when it ends
  ('client_cut').  Only what lies at or below such a confirmed seq counts as known at block_end
  for the preliminary per-block outcome of the recount.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import platform
import re
import secrets
import socket
import socketserver
import sys
import threading
import time
from pathlib import Path

LOCAL_HOST = "127.0.0.1"
FORMAT = "stand-v3.3"
_ID = re.compile(r"[0-9a-f]{32}")
MODES = {"controls-3500": 3500, "wire56-3300": 3300}
# controls-3500: rehearsal of the controls; wire56-3300: the settings fixed for the joint series
# (message 28): load window 3300 ms from block_open of the meter, deadline 3000 ms from the open of
# each task on the recipient.
MODE_PURPOSE = {"controls-3500": "rehearsal", "wire56-3300": "joint-series"}
PLACEMENT_ROLES = ("coordinator", "recipient", "meter", "service")
LOOPBACK_LABEL = "loopback"
_LABEL = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,39}")
DEADLINE_MS = 3000
PERIOD_MS = 100
PLANNED_SLOTS = (3, 10, 17, 24)   # internal adapter: planned order 1..4 -> meter slots
NORM_MS = 100
GAP_MS = 250
COMMON = ("event", "role", "clock_id", "seq", "perf_ns", "mono_ns", "wall_utc_ns", "mode")


def check_mode(mode: str) -> str:
    if mode not in MODES:
        raise SystemExit(f"unknown mode {mode!r}; one of {', '.join(MODES)}")
    return mode


def check_label(label) -> str:
    """A host label: a letter, then letters, digits, '_' or '-', at most 40 characters (so never an
    IP address, a host:port pair or a domain name)."""
    if type(label) is not str or _LABEL.fullmatch(label) is None:
        raise SystemExit(f"invalid host label {label!r}: a letter, then letters, digits, '_' or '-' (at most 40)")
    return label


def host_label_from(arg: str | None) -> str | None:
    """The host label of this process from the command line or STAND_HOST_LABEL (None if absent)."""
    text = arg or os.environ.get("STAND_HOST_LABEL")
    return check_label(text) if text else None


def parse_placement(text: str | None) -> dict:
    """'coordinator=CTRL,recipient=INTERNAL,meter=MTD-CONTROLLER,service=DMZ' -> role -> label.
    Every role of PLACEMENT_ROLES exactly once."""
    if not text:
        raise SystemExit("remote mode needs the placement: --placement or STAND_PLACEMENT "
                         "(coordinator=LABEL,recipient=LABEL,meter=LABEL,service=LABEL)")
    out = {}
    for item in text.split(","):
        role, sep, label = item.strip().partition("=")
        if not sep or role not in PLACEMENT_ROLES or role in out:
            raise SystemExit(f"placement: unknown or repeated role in {item!r}")
        out[role] = check_label(label)
    if set(out) != set(PLACEMENT_ROLES):
        raise SystemExit(f"placement must name every role: {', '.join(PLACEMENT_ROLES)}")
    return {r: out[r] for r in PLACEMENT_ROLES}


def clock_info() -> dict:
    out = {}
    for name in ("monotonic", "perf_counter", "time"):
        ci = time.get_clock_info(name)
        out[name] = {"implementation": ci.implementation, "resolution_s": ci.resolution,
                     "resolution_ns": max(1, math.ceil(ci.resolution * 1e9 - 1e-6)),
                     "adjustable": ci.adjustable, "monotonic": ci.monotonic}
    return out


def new_clock_id(role: str) -> str:
    """Random identifier of one process start (the origin of its clocks)."""
    return f"{role}-{secrets.token_hex(6)}"


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class Journal:
    def __init__(self, path, role: str, mode: str, clock_id: str | None = None, **start_fields):
        self.path = Path(path)
        if not self.path.parent.is_dir():
            raise SystemExit(f"journal directory does not exist: {self.path.parent.name}")
        self.role = role
        self.mode = check_mode(mode)
        self.clock_id = clock_id or new_clock_id(role)
        self._lock = threading.Lock()
        self._seq = 0
        self._finished = False
        try:
            self._fh = open(self.path, "x", encoding="utf-8", newline="\n")
        except FileExistsError:
            raise SystemExit(f"refusing an existing journal: {self.path.name}") from None
        self.clocks = clock_info()
        self.perf_resolution_ns = self.clocks["perf_counter"]["resolution_ns"]
        self.mono_resolution_ns = self.clocks["monotonic"]["resolution_ns"]
        self.write("start", clocks=self.clocks, python=sys.version.split()[0],
                   implementation=sys.implementation.name, platform=sys.platform,
                   machine=platform.machine(), journal_format=FORMAT, **start_fields)

    def write(self, event: str, derive=None, **fields) -> dict:
        """Append one record.  derive(rec) -> dict adds fields computed from this record's own
        clock readings (used where a recorded flag must agree exactly with the record's perf_ns)."""
        with self._lock:
            self._seq += 1
            rec = {"event": event, "role": self.role, "clock_id": self.clock_id, "seq": self._seq,
                   "perf_ns": time.perf_counter_ns(), "mono_ns": time.monotonic_ns(),
                   "wall_utc_ns": time.time_ns(), "mode": self.mode}
            if derive is not None:
                fields = {**fields, **derive(rec)}
            for k, v in fields.items():
                if k in rec:
                    raise ValueError(f"reserved field {k}")
                rec[k] = v
            self._fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")
            self._fh.flush()
            os.fsync(self._fh.fileno())
            return rec

    def close(self) -> None:
        with self._lock:
            if not self._fh.closed:
                self._fh.close()

    def finish(self, **fields) -> dict | None:
        """Write the single 'close' record and close the file; later calls do nothing.  Returns the
        close record (None on a later call)."""
        with self._lock:
            if self._finished:
                return None
            self._finished = True
        rec = self.write("close", **fields)
        self.close()
        return rec


def cut(j: Journal, msg: dict, settle=None) -> dict:
    """The boundary of this journal for one block (version 3.3, Codex message 38): one 'cut' record on
    this process's clock; the reply names its seq.  settle() -> bool waits until records this process
    still owes (written after their answer) are in the journal; if it returns False the reply is
    'busy' and nothing is written, so the coordinator records the boundary as unconfirmed."""
    run_id, block, cut_id = msg.get("run_id"), msg.get("block"), msg.get("cut_id")
    if not all(type(x) is str and _ID.fullmatch(x) for x in (run_id, block, cut_id)):
        return {"status": "error", "error": "cut needs run_id, block and cut_id (32 lowercase hex)"}
    if settle is not None and not settle():
        return {"status": "busy", "clock_id": j.clock_id, "cut_id": cut_id}
    try:
        rec = j.write("cut", run_id=run_id, block=block, cut_id=cut_id)
    except ValueError:            # journal closed (stop or planned restart)
        return {"status": "closed", "clock_id": j.clock_id, "cut_id": cut_id}
    return {"status": "cut", "clock_id": j.clock_id, "cut_id": cut_id, "cut_seq": rec["seq"]}


# ---------------------------------------------------------------- addresses

def parse_addr(text: str) -> tuple[str, int]:
    """'host:port' or '[v6]:port' -> (host, port)."""
    text = text.strip()
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port = rest.lstrip(":")
    else:
        host, _, port = text.rpartition(":")
    if not host or not port.isdigit():
        raise SystemExit("an address must be given as HOST:PORT")
    return host, int(port)


def addr_from(arg: str | None, env: str, default: str | None = None) -> tuple[str, int]:
    """Address from the command line, else from the environment variable env, else default."""
    text = arg or os.environ.get(env) or default
    if not text:
        raise SystemExit(f"no address: give it on the command line or in {env}")
    return parse_addr(text)


def format_addr(addr: tuple[str, int]) -> str:
    host, port = addr
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


# ---------------------------------------------------------------- line-JSON over TCP

def call_line(addr: tuple[str, int], line: str, timeout: float = 2.0) -> dict | None:
    """Send one line exactly as given (UTF-8, LF appended) and read one reply line."""
    if "\n" in line or "\r" in line:
        raise ValueError("one message is one line")
    with socket.create_connection(addr, timeout=timeout) as s:
        s.sendall((line + "\n").encode("utf-8"))
        with s.makefile("r", encoding="utf-8", newline="\n") as f:
            reply = f.readline()
    return json.loads(reply) if reply else None


def dumps_line(msg: dict) -> str:
    """Compact one-line JSON, the form printed by wire56.py."""
    return json.dumps(msg, ensure_ascii=False, separators=(",", ":"))


def call(addr: tuple[str, int], msg: dict, timeout: float = 2.0) -> dict | None:
    return call_line(addr, dumps_line(msg), timeout=timeout)


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    # On Windows SO_REUSEADDR would let a second process take a port in use; elsewhere it only
    # allows rebinding a port whose earlier connections are in TIME_WAIT.
    allow_reuse_address = os.name != "nt"


def _family(host: str):
    return socket.AF_INET6 if ":" in host else socket.AF_INET


def serve(bind: tuple[str, int], handle, on_ready=None, retry_s: float = 0.0):
    """Start a threaded line-JSON server on bind (port 0 = ephemeral).

    handle(msg, raw_line, server) -> reply dict; raw_line is the received line without its LF
    (the text whose SHA-256 is recorded for 'open' and 'block').  on_ready(port) runs after
    binding and before 'READY <port>' is printed on stdout.  A busy port is retried for retry_s
    seconds (a restarted recipient takes over the port of its predecessor).
    """

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            line = self.rfile.readline()
            if not line:
                return
            try:
                raw = line.decode("utf-8")
                if raw.endswith("\n"):
                    raw = raw[:-1]
                msg = json.loads(raw)
                if not isinstance(msg, dict):
                    raise ValueError("not an object")
                reply = handle(msg, raw, self.server)
            except Exception as exc:  # a malformed request must not stop the process
                reply = {"status": 500, "error": type(exc).__name__}
            if reply is not None:
                try:
                    self.wfile.write((dumps_line(reply) + "\n").encode("utf-8"))
                    self.wfile.flush()
                except OSError:
                    pass

    _Server.address_family = _family(bind[0])
    end = time.perf_counter() + retry_s
    while True:
        try:
            server = _Server(bind, Handler)
            break
        except OSError:
            if time.perf_counter() >= end:
                raise
            time.sleep(0.05)
    port = server.server_address[1]
    if on_ready:
        on_ready(port)
    sys.stdout.write(f"READY {port}\n")
    sys.stdout.flush()
    return server


def stop_server_later(server) -> None:
    threading.Thread(target=server.shutdown, daemon=True).start()


def sleep_until_perf(perf_ns: int) -> None:
    while True:
        rest = perf_ns - time.perf_counter_ns()
        if rest <= 0:
            return
        time.sleep(min(rest / 1e9, 0.02))


def role_journals(directory: Path, role: str) -> list[dict]:
    """Journals of one role in directory, for the 'stop' message with return_journals."""
    out = []
    for p in sorted(Path(directory).glob(f"{role}-*.jsonl")):
        out.append({"name": p.name, "text": p.read_bytes().decode("utf-8")})
    return out


def require_fresh_dir(directory: Path, role: str) -> None:
    """A node starts in a directory without journals of its role (one directory per run)."""
    if any(Path(directory).glob(f"{role}-*.jsonl")):
        raise SystemExit(f"journal directory already holds {role} journals; use a new directory for each run")


def hello(journal: Journal, role: str, host_label: str | None = None) -> dict:
    return {"status": 200, "role": role, "clock_id": journal.clock_id, "pid": os.getpid(),
            "python": sys.version.split()[0], "clocks": journal.clocks, "format": FORMAT,
            "mode": journal.mode, "window_ms": MODES[journal.mode], "host_label": host_label}
