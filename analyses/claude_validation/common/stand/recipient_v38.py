"""Final recipient of task parts, format stand-v3.8 (pilot 76, stage 1: the exchange level; stage 2, part 3: the
registration of the incoming lines of a task, PILOT132.md, items 2-3, Codex message 78).

    python -X utf8 -B recipient_v38.py --mode MODE --journal-dir DIR [--bind HOST:PORT] [--host-label LABEL]
        [--heartbeat-ms 100]
    (bind address also from STAND_BIND, default 127.0.0.1 with an ephemeral port; host label also from
     STAND_HOST_LABEL)

The recipient of version 3.4 (recipient_v3.py, not changed) with three new messages and one new record per incoming
line of a task.  The state of recipient_v3 lives in the closures of its main(), so it cannot be wrapped; this program
repeats its handling of every message of 3.4 with the same records and the same fields (open, refusal, renewal, part,
probe, reject, heartbeat, deadline_covered, alive_probe, cut, close; start with previous_clock_id, heartbeat_ns,
deadline_ns, host_label) and reuses its helpers _read_previous, _write_boot and _spawn_successor by import.  Records
carry the format string stand-v3.8.  Its server (serve_lines) is that of stand_common_v3.serve with two readings more
per received line: the number of bytes read, LF included, and the perf_counter reading taken when the line was read up
to its end; sc.serve itself is not changed.

Registration of the incoming lines (PILOT132.md, items 2-3; Codex message 78)
  clock_start {"type": "clock_start", "run_id", "block", "start_id"} (exact key set, 32 lowercase hex), sent by the
           coordinator just before GO to the clients of the block: record 'clock_start' (run_id, block, start_id,
           message_sha256); its perf_ns is the origin of the block on this process's perf_counter (a monotonic clock;
           time.monotonic has a step of 15.625 ms on this host).  Reply {"status": 200, run_id, block, start_id,
           clock_id, clock_start_seq}; a second clock_start of the same block is refused (409).
  line     one record per line received by serve_lines that is not a service message (service messages: hello,
           journals, stop, restart, cut, await_coverage, segment, alive, open, rotate, observe, clock_start; they come
           from the coordinator, the executor and the controller): written under the lock of the task records right
           after the record the line produced, with line_bytes (bytes read, LF included), lf (the line ended with LF),
           end_perf_ns (perf_counter when the end of the line was read), record_seq (the seq of the record the line
           produced: part, probe, refusal, renewal or reject; null for a line that is not JSON) and bound: true with
           the five keys when the line names an opened task (the line of that task), false otherwise (no key).  The
           perf_ns of the line record is the moment of the registration.  A handler called without the readings of
           the server (handle(..., arrival=None): the tests in one process) writes no line record.
  In the snapshot of observe every task carries
           lines           its line records with a seq below the observe record: {seq, bytes, occurred_ns,
                           received_ns}, occurred_ns = end_perf_ns - origin, received_ns = perf_ns of the line record -
                           origin (one clock of this process; null without a clock_start of the block)
           lines_complete  true only if the block has its clock_start, every line of the task ended with LF and was
                           read after the origin, no unbound line was registered after the origin, and every record of
                           the task after its open (probe, part, refusal, renewal, reject with its keys) is named by a
                           line record of the task (continuity); lines_reason names the first rule that fails
                           (no_block_clock, line_without_lf, line_before_the_block_clock, unbound_line_during_the_block,
                           line_not_registered), null when complete
  and the observe record and its reply carry line_clock {start_seq, until_ns}: until_ns = perf_ns of the observe record
  itself - origin (null without a clock_start).  Nothing of a role, a template or a command enters these fields; the
  bridge to the estimator (estimator_v38) builds its input from them alone.

New messages
  rotate   {"type": "rotate", "run_id", "block", "session", "task", "operation", "decision_id"} (exact key set, every
           value 32 lowercase hex): the lease of this task only is replaced by a new random lease, which no client
           knows; record 'rotation' (the five keys, decision_id, SHA-256 of the received line); reply
           {"status": 200, the five keys, decision_id, clock_id, rotation_seq}.  An attempt with the old lease is then
           answered 410 and recorded as 'refusal', a renewal as 'renewal' (the mechanism of 3.4).  A decision_id may
           rotate several tasks of one block (one decision covers the tasks of its block) but each task only once:
           a repeat of the pair (decision_id, task) is refused (409, 'decision_id repeated'), a decision_id already
           used in another block too (409, 'decision_id of another block'); a task that was not opened: 404.
  observe  {"type": "observe", "run_id", "block", "observe_id"} (exact key set, 32 hex): the snapshot of the records
           of the tasks of this block at the moment of the request, taken under the journal lock together with the
           record 'observe' (run_id, block, observe_id, tasks, snapshot_sha256, message_sha256).  tasks lists the
           tasks of the block in the order of their open records: {session, task, operation, records, lines,
           lines_complete, lines_reason}; records are the task's records of the kinds open, probe, part, refusal and
           renewal (the prefix of PILOT76.md, sec. 3), each {seq, event, tick, part, status, payload_bytes} (tick null
           where the record has none; status 410 for a refusal, 200 for the other kinds; payload_bytes only for a
           part), all with a seq below the seq of the observe record; lines and lines_complete as above.  seq is added
           to the fields of PILOT76.md, sec. 3: it gives the order of the two open records (a field outside behaviour
           that the side check needs).  A rotation is an action of the executor, not a record of the task's
           behaviour, and is not in the snapshot.  snapshot_sha256 = SHA-256 of the canonical JSON of tasks
           (sort_keys, separators ',' and ':', UTF-8).  The reply carries the same tasks and digest, line_clock,
           observe_id, clock_id and observe_seq.  A repeated observe_id is refused (409); a block without an opened
           task: 404.

Refused messages ('reject').  Every message that is not accepted is recorded as in 3.4 (kind, reason, status of the
reply), with four changes: (1) a reject carries only identifiers of the form of a key (32 lowercase hex; decision_id
and observe_id included) and part and tick only when they are integers, so no peer can put a value into the journal
that the closed schema refuses; (2) it carries message_sha256 of the received line; (3) its kind is the message type
only when that is a short lowercase word ([a-z_]{1,32}), otherwise 'invalid'; (4) a renewal or an attempt is accepted
only with a tick that is an int >= 0 (bool, float, string and negative values are refused, reason 'tick'), a probe
only with a probe_id of 1..128 printable ASCII characters without spaces (reason 'probe_id'); version 3.4 recorded
int(tick) of any such value and str(probe_id), which the closed schema refuses (a negative tick, an empty probe_id).
Where 3.4 ended the handling with an exception (a renewal or an attempt without an integer tick: reply 500 without a
record, a renewal after its lease had already changed), 3.8 records a reject with the reason 'tick' and changes
nothing.  The traffic of 3.4 clients (client_v3.py) is accepted and recorded as by recipient_v3.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import socketserver
import sys
import threading
import time
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import adapter_v3 as ad  # noqa: E402
import recipient_v3 as r34  # noqa: E402  (helpers _read_previous, _write_boot, _spawn_successor; unchanged)
import stand_common_v3 as sc  # noqa: E402

FORMAT_V38 = "stand-v3.8"
ROLE = "recipient"
ROTATE_KEYS = frozenset({"type", "run_id", "block", "session", "task", "operation", "decision_id"})
OBSERVE_KEYS = frozenset({"type", "run_id", "block", "observe_id"})
CLOCK_START_KEYS = frozenset({"type", "run_id", "block", "start_id"})
SNAPSHOT_EVENTS = ("open", "probe", "part", "refusal", "renewal")
TASK_LINE_EVENTS = ("probe", "part", "refusal", "renewal")   # records a line of a task produces (and reject)
STATUS_OF = {"open": 200, "probe": 200, "part": 200, "refusal": 410, "renewal": 200}
# messages of the coordinator, the executor and the controller: never lines of a task (PILOT132.md, item 3)
SERVICE_KINDS = frozenset({"hello", "journals", "stop", "restart", "cut", "await_coverage", "segment", "alive",
                           "open", "rotate", "observe", "clock_start"})
LINE_REASONS = ("no_block_clock", "line_without_lf", "line_before_the_block_clock", "unbound_line_during_the_block",
                "line_not_registered")
_KIND = re.compile(r"[a-z_]{1,32}")
_PROBE_ID = re.compile(r"[\x21-\x7e]{1,128}")


def tick_ok(tick) -> bool:
    """The tick of a renewal or an attempt: an int >= 0 (not bool)."""
    return type(tick) is int and tick >= 0


def probe_id_ok(pid) -> bool:
    """The probe_id of a probe: 1..128 printable ASCII characters without spaces."""
    return type(pid) is str and _PROBE_ID.fullmatch(pid) is not None


def make_rotate(ids: dict, decision_id: str) -> dict:
    """The rotate message for the task with the five keys ids."""
    return {"type": "rotate", **{k: ids[k] for k in ad.TASK_IDS}, "decision_id": decision_id}


def make_observe(run_id: str, block: str, observe_id: str) -> dict:
    return {"type": "observe", "run_id": run_id, "block": block, "observe_id": observe_id}


def make_clock_start(run_id: str, block: str, start_id: str) -> dict:
    return {"type": "clock_start", "run_id": run_id, "block": block, "start_id": start_id}


def check_clock_start(msg) -> str | None:
    if type(msg) is not dict or set(msg) != CLOCK_START_KEYS or msg.get("type") != "clock_start":
        return "clock_start keys"
    if not all(ad.opaque(msg[k]) for k in CLOCK_START_KEYS - {"type"}):
        return "identifier is not 32 lowercase hex"
    return None


def line_view(lines: list, clock, unbound_after_clock: bool, task_record_seqs) -> tuple[list, bool, str | None]:
    """The registration of one task at a snapshot (the same function for the recipient and for the checker,
    adapter_v38.snapshot_of).  lines: the task's line records in seq order as {seq, bytes, lf, end_perf_ns, perf_ns};
    clock: {seq, perf_ns} of the clock_start of the block or None; unbound_after_clock: an unbound line was registered
    after the clock_start; task_record_seqs: the seqs of the task's records after its open that a line must name
    (probe, part, refusal, renewal, reject with its keys).  Returns (entries, complete, reason)."""
    origin = None if clock is None else clock["perf_ns"]
    entries = [{"seq": x["seq"], "bytes": x["bytes"],
                "occurred_ns": None if origin is None else x["end_perf_ns"] - origin,
                "received_ns": None if origin is None else x["perf_ns"] - origin} for x in lines]
    named = {x.get("record_seq") for x in lines}
    if origin is None:
        reason = "no_block_clock"
    elif not all(x["lf"] is True for x in lines):
        reason = "line_without_lf"
    elif any(x["end_perf_ns"] < origin for x in lines):
        reason = "line_before_the_block_clock"
    elif unbound_after_clock:
        reason = "unbound_line_during_the_block"
    elif not set(task_record_seqs) <= named:
        reason = "line_not_registered"
    else:
        reason = None
    return entries, reason is None, reason


def check_rotate(msg) -> str | None:
    """None if msg is a valid rotate (form only), else the reason of refusal."""
    if type(msg) is not dict or set(msg) != ROTATE_KEYS or msg.get("type") != "rotate":
        return "rotate keys"
    if not all(ad.opaque(msg[k]) for k in ROTATE_KEYS - {"type"}):
        return "identifier is not 32 lowercase hex"
    return None


def check_observe(msg) -> str | None:
    if type(msg) is not dict or set(msg) != OBSERVE_KEYS or msg.get("type") != "observe":
        return "observe keys"
    if not all(ad.opaque(msg[k]) for k in OBSERVE_KEYS - {"type"}):
        return "identifier is not 32 lowercase hex"
    return None


def snapshot_entry(rec: dict) -> dict:
    """The form of one record in an observe snapshot."""
    ev = rec["event"]
    return {"seq": rec["seq"], "event": ev, "tick": rec.get("tick"), "part": rec.get("part"), "status": STATUS_OF[ev],
            "payload_bytes": rec.get("payload_bytes")}


def snapshot_sha256(tasks: list) -> str:
    return hashlib.sha256(json.dumps(tasks, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                          .encode("utf-8")).hexdigest()


def _sha_text(text: str) -> str:
    """SHA-256 of a text received from a peer; a lone surrogate is encoded as it came (surrogatepass), so the digest
    is defined for every JSON string; for any other text it equals sc.sha256_text."""
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _key(msg) -> tuple:
    return tuple(msg.get(k) for k in ad.TASK_IDS)


def _ids(msg) -> dict:
    """The task identifiers of a message whose task is known (the five keys of its open)."""
    return {k: msg[k] for k in ad.TASK_IDS}


def serve_lines(bind: tuple, node, on_ready=None, retry_s: float = 0.0):
    """stand_common_v3.serve (unchanged there) with the readings of the registration: for every line the number of
    bytes read (LF included), whether it ended with LF and the perf_counter reading taken as soon as the line was read
    to its end; they are passed as node.handle(msg, raw, server, arrival).  A line that is not a JSON object is passed
    to node.unparsed(arrival) and answered 500 as by sc.serve."""

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            line = self.rfile.readline()
            end = time.perf_counter_ns()
            if not line:
                return
            arrival = {"bytes": len(line), "lf": line.endswith(b"\n"), "end_perf_ns": end}
            msg = None
            try:
                raw = line.decode("utf-8")
                if raw.endswith("\n"):
                    raw = raw[:-1]
                msg = json.loads(raw)
                if not isinstance(msg, dict):
                    raise ValueError("not an object")
            except Exception as exc:  # a malformed request must not stop the process
                msg, reply = None, {"status": 500, "error": type(exc).__name__}
            if msg is not None:
                try:
                    reply = node.handle(msg, raw, self.server, arrival)
                except Exception as exc:
                    reply = {"status": 500, "error": type(exc).__name__}
            else:
                try:
                    node.unparsed(arrival)
                except Exception:  # the journal closed meanwhile
                    pass
            if reply is not None:
                try:
                    self.wfile.write((sc.dumps_line(reply) + "\n").encode("utf-8"))
                    self.wfile.flush()
                except (OSError, ValueError):   # peer gone, or a reply field that cannot be encoded
                    pass

    sc._Server.address_family = sc._family(bind[0])
    end = time.perf_counter() + retry_s
    while True:
        try:
            server = sc._Server(bind, Handler)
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


class Recipient:
    """One recipient process.  handle(msg, raw, server, arrival) is the line handler of serve_lines (sc.serve calls it
    with three arguments: then no line is registered); open_journal(port) its on_ready; heartbeat() the supervision
    loop (a thread).  Tests call these methods directly."""

    def __init__(self, jdir, mode: str, label=None, heartbeat_ms: int = 100, bind=(sc.LOCAL_HOST, 0)):
        self.jdir = Path(jdir)
        self.mode = sc.check_mode(mode)
        self.label = label
        self.heartbeat_ms = int(heartbeat_ms)
        self.bind = bind
        self.deadline_ns = sc.DEADLINE_MS * 1_000_000
        self.lock = threading.Lock()
        self.covered_cv = threading.Condition()
        # five keys -> {"lease", "entries": snapshot entries in seq order, "lines": its line records, "record_seqs":
        # the seqs of its records after the open that a line must name}
        self.tasks: dict[tuple, dict] = {}
        self.supervised: dict[tuple, dict] = {}
        self.covered: dict[tuple, dict] = {}
        self.decision_block: dict[str, tuple] = {}  # decision_id -> (run_id, block) of its first rotation
        self.rotated: set = set()                 # (decision_id, five keys)
        self.observed: set = set()                # observe_id
        self.clocks: dict[tuple, dict] = {}       # (run_id, block) -> {"seq", "perf_ns"} of its clock_start
        self.unbound: list[int] = []              # seqs of the unbound line records
        self.stop = threading.Event()
        self.j = None
        self.port = None

    # ------------------------------------------------------------ journal
    def open_journal(self, port) -> None:
        self.port = port
        clock_id = sc.new_clock_id(ROLE)
        previous = r34._read_previous(self.jdir)
        self.j = sc.Journal(self.jdir / f"{clock_id}.jsonl", ROLE, self.mode, clock_id=clock_id,
                            previous_clock_id=previous, heartbeat_ns=self.heartbeat_ms * 1_000_000,
                            deadline_ns=self.deadline_ns, host_label=self.label)
        r34._write_boot(self.jdir, clock_id)

    def reject(self, msg, raw, reason: str, status: int, **extra) -> dict:
        kind = msg.get("type") if isinstance(msg, dict) else None
        kind = kind if type(kind) is str and _KIND.fullmatch(kind) else "invalid"
        ids = {}
        if isinstance(msg, dict):
            ids = {k: msg[k] for k in ad.TASK_IDS + ("decision_id", "observe_id") if ad.opaque(msg.get(k))}
        rec = self.j.write("reject", kind=kind, reason=reason, **ids, **extra, message_sha256=_sha_text(raw))
        t = self.tasks.get(_key(msg)) if isinstance(msg, dict) and kind not in SERVICE_KINDS else None
        if t is not None:                         # a refused line of an opened task (registration: continuity)
            t["record_seqs"].append(rec["seq"])
        return {"status": status, "error": reason, "ack_seq": rec["seq"], "clock_id": self.j.clock_id}

    # ------------------------------------------------------------ registration of the incoming lines (under self.lock)
    def _clock_start(self, msg, raw):
        why = check_clock_start(msg)
        if why:
            return self.reject(msg, raw, why, 400)
        b = (msg["run_id"], msg["block"])
        if b in self.clocks:
            return self.reject(msg, raw, "block clock already started", 409)
        rec = self.j.write("clock_start", run_id=b[0], block=b[1], start_id=msg["start_id"],
                           message_sha256=sc.sha256_text(raw))
        self.clocks[b] = {"seq": rec["seq"], "perf_ns": rec["perf_ns"]}
        return {"status": 200, "run_id": b[0], "block": b[1], "start_id": msg["start_id"], "clock_id": self.j.clock_id,
                "clock_start_seq": rec["seq"]}

    def _register(self, msg, arrival: dict, out) -> None:
        """The line record of one received line (see the module docstring)."""
        k = _key(msg) if isinstance(msg, dict) else None
        t = self.tasks.get(k) if k is not None else None
        seq = out.get("ack_seq") if isinstance(out, dict) else None
        fields = {"line_bytes": arrival["bytes"], "lf": arrival["lf"], "end_perf_ns": arrival["end_perf_ns"],
                  "record_seq": seq if type(seq) is int else None}
        if t is None:
            rec = self.j.write("line", bound=False, **fields)
            self.unbound.append(rec["seq"])
            return
        rec = self.j.write("line", **dict(zip(ad.TASK_IDS, k)), bound=True, **fields)
        t["lines"].append({"seq": rec["seq"], "bytes": arrival["bytes"], "lf": arrival["lf"],
                           "end_perf_ns": arrival["end_perf_ns"], "perf_ns": rec["perf_ns"],
                           "record_seq": fields["record_seq"]})

    def unparsed(self, arrival: dict) -> None:
        """A line that is not a JSON object (answered 500 without a record, as in 3.4): an unbound line record."""
        with self.lock:
            self._register(None, arrival, None)

    def _line_view(self, k: tuple, t: dict, clock) -> tuple:
        after = clock is not None and any(s > clock["seq"] for s in self.unbound)
        return line_view(t["lines"], clock, after, t["record_seqs"])

    # ------------------------------------------------------------ messages of 3.4 that are not task records
    def _restart(self, graceful: bool, delay_ms: int) -> None:
        time.sleep(0.05)  # let the reply leave first
        if graceful:
            self.stop.set()
            self.j.finish(reason="planned restart")
        r34._spawn_successor(self.bind[0], self.port, delay_ms)
        os._exit(0)

    def await_coverage(self, msg) -> dict:
        k = _key(msg)
        if not all(ad.opaque(x) for x in k):
            return {"status": 400, "error": "identifiers"}
        timeout = min(max(int(msg.get("timeout_ms", 0)), 0), 60_000) / 1000
        end = time.monotonic() + timeout
        with self.covered_cv:
            while k not in self.covered:
                with self.lock:
                    known = k in self.tasks
                if not known:
                    return {"status": 404, "error": "task not open", "clock_id": self.j.clock_id}
                rest = end - time.monotonic()
                if rest <= 0 or self.stop.is_set():
                    return {"status": "pending", **dict(zip(ad.TASK_IDS, k)), "clock_id": self.j.clock_id}
                self.covered_cv.wait(min(rest, 0.05))
            c = self.covered[k]
        return {"status": "covered", **dict(zip(ad.TASK_IDS, k)), "clock_id": self.j.clock_id,
                "covered_seq": c["seq"], "covering_seq": c["covering_seq"],
                "since_open_mono_ns": c["since_open_mono_ns"]}

    # ------------------------------------------------------------ the handler
    def handle(self, msg, raw, server, arrival=None):
        j = self.j
        kind = msg.get("type")
        if kind == "hello":
            return sc.hello(j, ROLE, self.label)
        if kind == "journals":
            return {"status": 200, "journals": sc.role_journals(self.jdir, ROLE)}
        if kind == "stop":
            out = {"status": 200}
            if msg.get("return_journals"):
                self.stop.set()
                j.finish(reason="stop")
                out["journals"] = sc.role_journals(self.jdir, ROLE)
            sc.stop_server_later(server)
            return out
        if kind == "restart":
            graceful = bool(msg.get("graceful"))
            out = {"status": 200, "clock_id": j.clock_id}
            if graceful:
                self.stop.set()
                rec, b = j.finish_boundary(reason="planned restart")
                if rec is not None:
                    out["close_seq"] = rec["seq"]
                    out.update(b)
            threading.Thread(target=self._restart, args=(graceful, int(msg.get("successor_delay_ms", 0))),
                             daemon=True).start()
            return out
        if kind == "cut":
            return sc.cut(j, msg)
        if kind == "await_coverage":
            return self.await_coverage(msg)
        if kind == "segment":
            return sc.segment(self.jdir, ROLE, msg)
        if kind == "alive":
            ids = {f: msg.get(f) for f in ("run_id", "block", "probe_id")}
            if not all(isinstance(v, str) and ad.opaque(v) for v in ids.values()):
                return {"status": 400, "error": "identifiers", "clock_id": j.clock_id}
            rec = j.write("alive_probe", **ids)
            return {"status": 200, "clock_id": j.clock_id, "probe_id": ids["probe_id"], "alive_seq": rec["seq"]}
        with self.lock:
            if kind == "open":
                return self._open(msg, raw)
            if kind == "rotate":
                return self._rotate(msg, raw)
            if kind == "observe":
                return self._observe(msg, raw)
            if kind == "clock_start":
                return self._clock_start(msg, raw)
            if kind not in ("renew", "attempt", "probe"):
                out = self.reject(msg, raw, "message type", 400)
            else:
                out = self._task_message(kind, msg, raw)
            if arrival is not None:               # a line of a task (or unbound): its registration
                self._register(msg, arrival, out)
            return out

    # ------------------------------------------------------------ task records (called under self.lock)
    def _open(self, msg, raw):
        why = ad.check_open(msg)
        if why:
            return self.reject(msg, raw, why, 400)
        k = _key(msg)
        if k in self.tasks:
            return self.reject(msg, raw, "already open", 409)
        rec = self.j.write("open", **_ids(msg), operation_type=msg["operation_type"], message_sha256=sc.sha256_text(raw))
        self.tasks[k] = {"lease": msg["lease"], "entries": [snapshot_entry(rec)], "lines": [], "record_seqs": []}
        self.supervised[k] = {"open_mono_ns": rec["mono_ns"], "open_seq": rec["seq"]}
        return {"status": 200, **_ids(msg), "clock_id": self.j.clock_id, "open_mono_ns": rec["mono_ns"]}

    def _task_message(self, kind, msg, raw):
        j = self.j
        k = _key(msg)
        t = self.tasks.get(k)
        part = msg.get("part")
        payload = msg.get("payload")
        extra = {}
        if type(part) is int:
            extra["part"] = part
        if type(msg.get("tick")) is int:
            extra["tick"] = msg["tick"]
        if isinstance(payload, str):
            extra["payload_sha256"] = _sha_text(payload)
        if t is None:
            return self.reject(msg, raw, "task not open", 404, **extra)
        if kind == "renew":
            tick = msg.get("tick")
            if not tick_ok(tick):
                return self.reject(msg, raw, "tick", 400, **extra)
            lease = secrets.token_hex(16)
            rec = j.write("renewal", **_ids(msg), tick=tick)
            t["lease"] = lease
            t["entries"].append(snapshot_entry(rec))
            t["record_seqs"].append(rec["seq"])
            return {"status": 200, "lease": lease, "ack_seq": rec["seq"], "clock_id": j.clock_id}
        if type(part) is not int or part not in (1, 2, 3):
            return self.reject(msg, raw, "part number", 400, **extra)
        if kind == "probe":
            pid = msg.get("probe_id")
            if not probe_id_ok(pid):
                return self.reject(msg, raw, "probe_id", 400, **extra)
            rec = j.write("probe", **_ids(msg), part=part, probe_id=pid)
            t["entries"].append(snapshot_entry(rec))
            t["record_seqs"].append(rec["seq"])
            return {"status": 200, "ack_seq": rec["seq"], "clock_id": j.clock_id}
        tick = msg.get("tick")
        if not tick_ok(tick):
            return self.reject(msg, raw, "tick", 400, **extra)
        if msg.get("lease") != t["lease"]:
            rec = j.write("refusal", **_ids(msg), tick=tick, part=part, status=410)
            t["entries"].append(snapshot_entry(rec))
            t["record_seqs"].append(rec["seq"])
            return {"status": 410, "ack_seq": rec["seq"], "clock_id": j.clock_id}
        data = payload.encode("utf-8", "surrogatepass") if isinstance(payload, str) else b""
        rec = j.write("part", **_ids(msg), tick=tick, part=part, payload_sha256=hashlib.sha256(data).hexdigest(),
                      payload_bytes=len(data))
        t["entries"].append(snapshot_entry(rec))
        t["record_seqs"].append(rec["seq"])
        return {"status": 200, "ack_seq": rec["seq"], "clock_id": j.clock_id}

    def _rotate(self, msg, raw):
        why = check_rotate(msg)
        if why:
            return self.reject(msg, raw, why, 400)
        k = _key(msg)
        t = self.tasks.get(k)
        if t is None:
            return self.reject(msg, raw, "task not open", 404)
        did = msg["decision_id"]
        first = self.decision_block.get(did)
        if first is not None and first != (k[0], k[1]):
            return self.reject(msg, raw, "decision_id of another block", 409)
        if (did, k) in self.rotated:
            return self.reject(msg, raw, "decision_id repeated", 409)
        lease = secrets.token_hex(16)
        rec = self.j.write("rotation", **_ids(msg), decision_id=did, message_sha256=sc.sha256_text(raw))
        t["lease"] = lease                        # a rotation is not a record of the snapshot (see the docstring)
        self.decision_block.setdefault(did, (k[0], k[1]))
        self.rotated.add((did, k))
        return {"status": 200, **_ids(msg), "decision_id": did, "clock_id": self.j.clock_id, "rotation_seq": rec["seq"]}

    def _observe(self, msg, raw):
        why = check_observe(msg)
        if why:
            return self.reject(msg, raw, why, 400)
        if msg["observe_id"] in self.observed:
            return self.reject(msg, raw, "observe_id repeated", 409)
        b = (msg["run_id"], msg["block"])
        mine = sorted(((k, t) for k, t in self.tasks.items() if (k[0], k[1]) == b),
                      key=lambda kt: kt[1]["entries"][0]["seq"])
        if not mine:
            return self.reject(msg, raw, "no task of the block", 404)
        clock = self.clocks.get(b)
        tasks = []
        for k, t in mine:
            lines, complete, reason = self._line_view(k, t, clock)
            tasks.append({"session": k[2], "task": k[3], "operation": k[4], "records": [dict(e) for e in t["entries"]],
                          "lines": lines, "lines_complete": complete, "lines_reason": reason})
        digest = snapshot_sha256(tasks)

        def line_clock(rec):        # the moment of the snapshot: the perf_ns of this very record
            return {"line_clock": None if clock is None else {"start_seq": clock["seq"],
                                                              "until_ns": rec["perf_ns"] - clock["perf_ns"]}}

        rec = self.j.write("observe", derive=line_clock, run_id=b[0], block=b[1], observe_id=msg["observe_id"],
                           tasks=tasks, snapshot_sha256=digest, message_sha256=sc.sha256_text(raw))
        self.observed.add(msg["observe_id"])
        return {"status": 200, "run_id": b[0], "block": b[1], "observe_id": msg["observe_id"],
                "clock_id": self.j.clock_id, "observe_seq": rec["seq"], "tasks": tasks, "snapshot_sha256": digest,
                "line_clock": rec["line_clock"]}

    # ------------------------------------------------------------ supervision (as in 3.4)
    def heartbeat(self) -> None:
        j = self.j
        u = j.mono_resolution_ns
        period = self.heartbeat_ms * 1_000_000
        t0 = time.perf_counter_ns()
        n = 0
        while not self.stop.is_set():
            n += 1
            done = []
            with self.lock:
                scope = sorted({(k[0], k[1]) for k in self.supervised})
                try:
                    rec = j.write("heartbeat", hb=n, scope=[list(s) for s in scope])
                    for k, s in sorted(self.supervised.items()):
                        d = rec["mono_ns"] - s["open_mono_ns"]
                        if d - u >= self.deadline_ns:
                            c = j.write("deadline_covered", **dict(zip(ad.TASK_IDS, k)), open_seq=s["open_seq"],
                                        covering_seq=rec["seq"], since_open_mono_ns=d)
                            done.append((k, {"seq": c["seq"], "covering_seq": rec["seq"], "since_open_mono_ns": d}))
                except ValueError:  # journal closed during a planned restart or a stop
                    return
                for k, c in done:
                    del self.supervised[k]
            if done:
                with self.covered_cv:
                    self.covered.update(done)
                    self.covered_cv.notify_all()
            sc.sleep_until_perf(t0 + n * period)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="recipient_v38")
    ap.add_argument("--journal-dir", required=True)
    ap.add_argument("--mode", required=True)
    ap.add_argument("--bind")
    ap.add_argument("--heartbeat-ms", type=int, default=100)
    ap.add_argument("--start-delay-ms", type=int, default=0)
    ap.add_argument("--host-label")
    args = ap.parse_args(argv)
    sc.FORMAT = FORMAT_V38           # this process only: journal and hello carry stand-v3.8
    mode = sc.check_mode(args.mode)
    label = sc.host_label_from(args.host_label)
    jdir = Path(args.journal_dir)
    if not jdir.is_dir():
        raise SystemExit("journal directory does not exist")
    if not (jdir / r34.BOOT_FILE).is_file():
        sc.require_fresh_dir(jdir, ROLE)   # a first start; a restart finds the boot file of its predecessor
    bind = sc.addr_from(args.bind, "STAND_BIND", f"{sc.LOCAL_HOST}:0")
    if args.start_delay_ms > 0:
        time.sleep(args.start_delay_ms / 1000)
    node = Recipient(jdir, mode, label=label, heartbeat_ms=args.heartbeat_ms, bind=bind)
    server = serve_lines(bind, node, on_ready=node.open_journal, retry_s=15.0)
    hb = threading.Thread(target=node.heartbeat, daemon=True)
    hb.start()
    try:
        server.serve_forever(poll_interval=0.05)
    finally:
        node.stop.set()
        hb.join(timeout=1.0)
        server.server_close()
        node.j.finish(reason="stop")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
