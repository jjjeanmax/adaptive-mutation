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

Version 3.4 (Codex message 52)
* Clock source: every start record carries clock_source: the kernel boot id
  (/proc/sys/kernel/random/boot_id) and the kernel clocksource
  (/sys/devices/system/clocksource/clocksource0/current_clocksource), each either read or null with
  the reason why it is absent, and the Python function of each mark (functions).  'hello' returns the
  same dictionary.  Nothing is substituted when a file is absent (e.g. on Windows).
* Boundary digests: a journal keeps a running SHA-256 chain over its own bytes.  A boundary record
  (cut; the close of a planned restart; a client's done/abort; the coordinator's block_end and seal)
  closes a segment: chain_k = SHA-256(bytes of chain_{k-1} + journal bytes after boundary k-1 up to
  and including the line of boundary k), chain_0 = 64 zeros.  The reply naming a node's or a client's
  boundary carries from_bytes, to_bytes, previous_chain_sha256 and chain_sha256 (the coordinator
  records its own in block_file and run_end).  'segment' returns the bytes of one
  closed segment of a journal of this role (not recorded).
* AfterReply: a handler may return AfterReply(reply, after); serve() writes and flushes the reply
  first and only then calls after(written, perf_ns) (used by the test service to record an answer
  after it was sent).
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
FORMAT = "stand-v3.4"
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


BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id"
CLOCKSOURCE_PATH = "/sys/devices/system/clocksource/clocksource0/current_clocksource"
# the Python function that takes each mark of every record (Journal.write)
CLOCK_FUNCTIONS = {"perf_ns": "time.perf_counter_ns", "mono_ns": "time.monotonic_ns", "wall_utc_ns": "time.time_ns"}
ZERO_CHAIN = "0" * 64
_SOURCE_PATHS = (("boot_id", BOOT_ID_PATH), ("clocksource", CLOCKSOURCE_PATH))


def clock_source(paths=_SOURCE_PATHS) -> dict:
    """Version 3.4: the kernel boot and clock source of this host as far as they can be read, never
    substituted.  Exactly one of a value and the reason of its absence is not None."""
    out = {"functions": dict(CLOCK_FUNCTIONS)}
    for key, path in paths:
        value, why = None, None
        try:
            value = Path(path).read_text(encoding="ascii").strip() or None
            why = None if value else "empty file"
        except FileNotFoundError:
            why = f"no such file on platform {sys.platform}"
        except (OSError, UnicodeDecodeError) as exc:
            why = f"unreadable: {type(exc).__name__}"
        out[key], out[key + "_path"], out[key + "_absent"] = value, path, why
    return out


def chain_step(previous_hex: str, data: bytes) -> str:
    """One link of the boundary chain: SHA-256 of the 32 bytes of the previous chain and the segment."""
    return hashlib.sha256(bytes.fromhex(previous_hex) + data).hexdigest()


def canonical_line(rec: dict) -> bytes:
    """The bytes Journal.write produces for one record (sort_keys, ensure_ascii false, LF)."""
    return (json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")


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
        # version 3.4: bytes written, end of the last boundary, its chain and the running hash after it
        self._bytes = 0
        self._from = 0
        self._chain = ZERO_CHAIN
        self._h = hashlib.sha256(bytes(32))
        try:
            self._fh = open(self.path, "x", encoding="utf-8", newline="\n")
        except FileExistsError:
            raise SystemExit(f"refusing an existing journal: {self.path.name}") from None
        self.clocks = clock_info()
        self.perf_resolution_ns = self.clocks["perf_counter"]["resolution_ns"]
        self.mono_resolution_ns = self.clocks["monotonic"]["resolution_ns"]
        self.clock_source = clock_source()
        self.write("start", clock_source=self.clock_source, clocks=self.clocks, python=sys.version.split()[0],
                   implementation=sys.implementation.name, platform=sys.platform,
                   machine=platform.machine(), journal_format=FORMAT, **start_fields)

    def _append(self, event: str, derive, fields: dict, boundary: bool):
        with self._lock:
            # the seq is taken only once the line is built and encoded: a field that cannot be written (e.g. a
            # lone surrogate received from a peer) raises before any state changes, so it leaves no seq gap
            rec = {"event": event, "role": self.role, "clock_id": self.clock_id, "seq": self._seq + 1,
                   "perf_ns": time.perf_counter_ns(), "mono_ns": time.monotonic_ns(),
                   "wall_utc_ns": time.time_ns(), "mode": self.mode}
            if derive is not None:
                fields = {**fields, **derive(rec)}
            for k, v in fields.items():
                if k in rec:
                    raise ValueError(f"reserved field {k}")
                rec[k] = v
            line = json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n"
            data = line.encode("utf-8")       # the file is UTF-8 with newline="\n": exactly these bytes
            if self._fh.closed:
                raise ValueError("I/O operation on closed file")
            self._seq += 1
            self._fh.write(line)
            self._fh.flush()
            os.fsync(self._fh.fileno())
            self._bytes += len(data)
            self._h.update(data)
            if not boundary:
                return rec, None
            chain = self._h.hexdigest()
            b = {"from_bytes": self._from, "to_bytes": self._bytes, "previous_chain_sha256": self._chain,
                 "chain_sha256": chain}
            self._from, self._chain = self._bytes, chain
            self._h = hashlib.sha256(bytes.fromhex(chain))
            return rec, b

    def write(self, event: str, derive=None, **fields) -> dict:
        """Append one record.  derive(rec) -> dict adds fields computed from this record's own
        clock readings (used where a recorded flag must agree exactly with the record's perf_ns)."""
        return self._append(event, derive, fields, False)[0]

    def write_boundary(self, event: str, derive=None, **fields):
        """Version 3.4: append a boundary record; returns (record, digest of the segment it closes)."""
        return self._append(event, derive, fields, True)

    def close(self) -> None:
        with self._lock:
            if not self._fh.closed:
                self._fh.close()

    def abandon(self) -> None:
        """Version 3.4 (interruption control): close the file without a close record; a later write
        raises ValueError as on any closed file."""
        with self._lock:
            self._finished = True
            if not self._fh.closed:
                self._fh.close()

    def finish(self, **fields) -> dict | None:
        """Write the single 'close' record and close the file; later calls do nothing.  Returns the
        close record (None on a later call)."""
        return self.finish_boundary(**fields)[0]

    def finish_boundary(self, **fields):
        """As finish, but the close record is a boundary (version 3.4: a planned restart of the
        recipient); returns (record, digest) or (None, None) on a later call."""
        with self._lock:
            if self._finished:
                return None, None
            self._finished = True
        out = self.write_boundary("close", **fields)
        self.close()
        return out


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
        rec, b = j.write_boundary("cut", run_id=run_id, block=block, cut_id=cut_id)
    except ValueError:            # journal closed (stop or planned restart)
        return {"status": "closed", "clock_id": j.clock_id, "cut_id": cut_id}
    # version 3.4: the reply carries the chain digest of the segment closed by this cut record
    return {"status": "cut", "clock_id": j.clock_id, "cut_id": cut_id, "cut_seq": rec["seq"], **b}


_CLOCK_NAME = re.compile(r"[a-z]+-[0-9a-f]{12}")


def segment(directory, role: str, msg: dict) -> dict:
    """Version 3.4: the bytes [from_bytes, to_bytes) of the journal <clock_id>.jsonl of this role in
    directory (a closed segment, fixed once written).  Not recorded."""
    clock, a, b = msg.get("clock_id"), msg.get("from_bytes"), msg.get("to_bytes")
    if (type(clock) is not str or _CLOCK_NAME.fullmatch(clock) is None or not clock.startswith(role + "-")
            or type(a) is not int or type(b) is not int or a < 0 or b <= a):
        return {"status": "error", "error": "segment needs clock_id of this role and 0 <= from_bytes < to_bytes"}
    p = Path(directory) / f"{clock}.jsonl"
    if not p.is_file():
        return {"status": 404, "error": "no such journal"}
    with open(p, "rb") as f:
        f.seek(a)
        data = f.read(b - a)
    if len(data) != b - a:
        return {"status": 416, "error": "journal shorter than to_bytes"}
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return {"status": 422, "error": "segment is not UTF-8"}
    return {"status": "segment", "clock_id": clock, "from_bytes": a, "to_bytes": b, "text": text}


class AfterReply:
    """A reply whose follow-up runs only after the reply line was written to the socket (version 3.4)."""

    def __init__(self, reply: dict, after):
        self.reply, self.after = reply, after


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
            after = None
            if isinstance(reply, AfterReply):
                reply, after = reply.reply, reply.after
            written = False
            if reply is not None:
                try:
                    self.wfile.write((dumps_line(reply) + "\n").encode("utf-8"))
                    self.wfile.flush()
                    written = True
                except (OSError, ValueError):   # peer gone, or a reply field that cannot be encoded
                    pass
            if after is not None:             # version 3.4: only after the reply left (or failed)
                after(written, time.perf_counter_ns())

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
            "mode": journal.mode, "window_ms": MODES[journal.mode], "host_label": host_label,
            "clock_source": journal.clock_source}
