"""Delivery service of version 3.4 in format stand-v3.8 (pilot 76, stage 1): the message 'count' and the record
'reject'.

    python -X utf8 -B service_v38.py --mode MODE --journal-dir DIR [--bind HOST:PORT] [--host-label LABEL]
    (bind address also from STAND_BIND, host label from STAND_HOST_LABEL)

The service of version 3.4 (service_v3.py, not changed) keeps its state in the closures of its main(); this program
repeats its handling with the same records: 'accept' (request_id, the five keys as received or null, read_perf_ns)
when the request line is read, 'answer' (the same keys, delay_ms, held_ns, accept_seq, reply_written,
replied_perf_ns) after the reply was written, both by one writer thread in queue order; 'delay_set'; 'cut' after
every owed record is written; 'segment', 'journals', 'stop', 'hello'.  Records carry stand-v3.8.

New in 3.8
* count {"type": "count", "run_id", "block", "count_id"} (exact key set, 32 lowercase hex): the number of this
  journal's 'accept' records whose read_perf_ns lies in [t - 1000 ms, t), where t is the perf_counter reading of this
  process taken when the count line is handled.  Read marks are taken and queued under one lock, so the queue order
  is the order of the readings; the writer thread computes the number after it has written every accept read before
  t and writes the record 'count' (run_id, block, count_id, request_perf_ns = t, window_ns, accepts,
  first_accept_seq and last_accept_seq of the counted records or null, message_sha256).  Every accept it counts
  therefore precedes it in the journal.  Reply {"status": "ok", clock_id, run_id, block, count_id, count_seq,
  accepts, window_ns, request_perf_ns}; a repeated count_id is refused (409).  After the reply was written (as the
  answer of a bg request, sc.AfterReply) the record 'count_answer' (run_id, block, count_id, count_seq, reply_written,
  replied_perf_ns) is queued: the horizon of the forecast, accept records in the 1000 ms after the reply to count
  (PILOT76.md, sec. 2), is [replied_perf_ns, replied_perf_ns + 1000 ms) on the same clock, recounted from this journal.
* reject: a request whose request_id does not have the form of a key (32 hex, or <task>:NNN) is recorded as 'reject'
  (kind bg, reason request_id) and answered 400; version 3.4 recorded it as accept/answer with 'invalid:' and its ASCII
  JSON.  A malformed count or delay and an unknown message type are recorded as 'reject' too (3.4: no record, or an
  exception).  A reject carries kind, reason and message_sha256 only.
* close carries owed: the number of records still owed when the journal was closed (queued and not yet written, after
  settle() waited up to 2 s).  A record owed at the close is lost (the writer cannot write after the close), so a close
  shows that every accept read before it is in the journal only when owed = 0 (adapter_v38.horizon_accepts).
* process_time (stage 2, part 3; PILOT76.md, sec. 5: the CPU time of the delivery service, a new measurement): after
  every cut that is written, a record with run_id, block and cut_id of the cut message, cut_seq, process_time_ns
  (time.process_time_ns of this process, all threads, read after the cut record was written), resolution_ns and
  implementation of time.get_clock_info("process_time"); and once right after the start record (seq 2, before the
  process serves anything), with run_id, block, cut_id and cut_seq null: the start reading.  The checker
  (evaluate_v38) takes the difference of the readings after two adjacent cuts of one process as the CPU time of the
  block of the later cut, with the declared step u = 15.625 ms of this host (README stand, sec. 0.15); for the first
  block of the process the earlier reading is the start reading (the service is idle before its first block: the
  coordinator only asks hello).  The cut and its reply are those of 3.4.
"""
from __future__ import annotations

import argparse
import collections
import math
import queue
import re
import sys
import threading
import time
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import adapter_v3 as ad  # noqa: E402
import service_v3 as s34  # noqa: E402  (_keys_of and the form of a key; unchanged)
import stand_common_v3 as sc  # noqa: E402

FORMAT_V38 = "stand-v3.8"
ROLE = "service"
COUNT_KEYS = frozenset({"type", "run_id", "block", "count_id"})
COUNT_WINDOW_MS = 1000
COUNT_REPLY_TIMEOUT_S = 5.0
_KIND = re.compile(r"[a-z_]{1,32}")


def make_count(run_id: str, block: str, count_id: str) -> dict:
    return {"type": "count", "run_id": run_id, "block": block, "count_id": count_id}


def check_count(msg) -> str | None:
    if type(msg) is not dict or set(msg) != COUNT_KEYS or msg.get("type") != "count":
        return "count keys"
    if not all(ad.opaque(msg[k]) for k in COUNT_KEYS - {"type"}):
        return "identifier is not 32 lowercase hex"
    return None


def request_id_ok(rid) -> bool:
    """The form of a key of version 3.4 (service_v3._REQUEST_ID): 32 hex, or <task>:NNN."""
    return type(rid) is str and s34._REQUEST_ID.fullmatch(rid) is not None


class Service:
    """One service process; handle(msg, raw, server) is the line handler of sc.serve, open_journal(port) its on_ready,
    writer() the single writer of accept, answer and count records (a thread)."""

    def __init__(self, jdir, mode: str, label=None, count_window_ms: int = COUNT_WINDOW_MS):
        self.jdir = Path(jdir)
        self.mode = sc.check_mode(mode)
        self.label = label
        self.window_ns = int(count_window_ms) * 1_000_000
        self.delays: dict[str, int] = {}
        self.lock = threading.Lock()          # delays and count_ids
        self.rlock = threading.Lock()         # a read mark and its place in the queue are taken together
        self.owed = threading.Condition()     # records queued but not yet written
        self.pending = [0]
        self.records: queue.SimpleQueue = queue.SimpleQueue()
        self.accept_seq: dict = {}
        self.recent = collections.deque()     # (read_perf_ns, seq) of written accepts inside the longest window still needed
        self.count_ids: set = set()
        self.j = None

    def open_journal(self, port) -> None:
        """The journal and, at once, the start reading of the CPU time (seq 2; the server is not serving yet)."""
        clock_id = sc.new_clock_id(ROLE)
        self.j = sc.Journal(self.jdir / f"{clock_id}.jsonl", ROLE, self.mode, clock_id=clock_id, host_label=self.label)
        self.process_time(None, None, None, None)

    def settle(self, timeout: float = 2.0) -> bool:
        with self.owed:
            return self.owed.wait_for(lambda: self.pending[0] == 0, timeout=timeout)

    def finish(self) -> None:
        """settle() and then the close record with the number of records still owed (0 unless settle timed out)."""
        self.settle()
        with self.owed:
            owed = self.pending[0]
        self.j.finish(owed=owed)

    def _queue(self, kind, token, fields, owed: int) -> None:
        with self.owed:
            self.pending[0] += owed
        self.records.put((kind, token, fields))

    def writer(self) -> None:
        """The only writer of accept, answer, count and count_answer records, in queue order (accept and count in the
        order of their read marks)."""
        while True:
            item = self.records.get()
            if item is None:
                return
            kind, token, fields = item
            try:
                j = self.j
                if kind == "accept":
                    rec = j.write("accept", **fields)
                    self.accept_seq[token] = rec["seq"]
                    t = fields["read_perf_ns"]
                    self.recent.append((t, rec["seq"]))
                    while self.recent and self.recent[0][0] < t - self.window_ns:
                        self.recent.popleft()     # later count marks are not earlier than t (one lock, one queue)
                elif kind == "answer":
                    a = self.accept_seq.pop(token, None)
                    if a is not None:             # its accept record could not be written (journal closed)
                        j.write("answer", **fields, accept_seq=a)
                elif kind == "count_answer":
                    j.write("count_answer", **fields)
                else:
                    t = fields["request_perf_ns"]
                    inside = [s for (r, s) in self.recent if t - self.window_ns <= r < t]
                    token["record"] = j.write("count", **fields, window_ns=self.window_ns, accepts=len(inside),
                                              first_accept_seq=inside[0] if inside else None,
                                              last_accept_seq=inside[-1] if inside else None)
            except ValueError:                    # journal already closed by stop
                pass
            finally:
                if kind == "count":
                    token["done"].set()
                with self.owed:
                    self.pending[0] -= 1
                    self.owed.notify_all()

    def reject(self, msg, raw, reason: str, status) -> dict:
        kind = msg.get("type") if isinstance(msg, dict) else None
        kind = kind if type(kind) is str and _KIND.fullmatch(kind) else "invalid"
        rec = self.j.write("reject", kind=kind, reason=reason, message_sha256=sc.sha256_text(raw))
        return {"status": status, "error": reason, "reject_seq": rec["seq"], "clock_id": self.j.clock_id}

    def handle(self, msg, raw, server):
        j = self.j
        kind = msg.get("type")
        if kind == "hello":
            return sc.hello(j, ROLE, self.label)
        if kind == "journals":
            return {"status": 200, "journals": sc.role_journals(self.jdir, ROLE)}
        if kind == "stop":
            out = {"status": "ok"}
            if msg.get("return_journals"):
                self.finish()
                out["journals"] = sc.role_journals(self.jdir, ROLE)
            sc.stop_server_later(server)
            return out
        if kind == "bg":
            return self._bg(msg, raw)
        if kind == "count":
            return self._count(msg, raw)
        if kind == "delay":
            rid, delay = msg.get("request_id"), msg.get("delay_ms")
            if not request_id_ok(rid) or type(delay) is not int or delay < 0:
                return self.reject(msg, raw, "delay", 400)
            with self.lock:
                self.delays[rid] = delay
            j.write("delay_set", request_id=rid, delay_ms=delay)
            return {"status": "ok"}
        if kind == "segment":
            return sc.segment(self.jdir, ROLE, msg)
        if kind == "cut":
            out = sc.cut(j, msg, settle=self.settle)
            if out.get("status") == "cut":
                self.process_time(msg["run_id"], msg["block"], msg["cut_id"], out["cut_seq"])
            return out
        return self.reject(msg, raw, "message type", 400)

    def process_time(self, run_id, block, cut_id, cut_seq) -> None:
        """The record process_time after a cut, or after the start record with every key null (see the module
        docstring); the journal may close meanwhile."""
        t = time.process_time_ns()
        info = time.get_clock_info("process_time")
        try:
            self.j.write("process_time", run_id=run_id, block=block, cut_id=cut_id, cut_seq=cut_seq,
                         process_time_ns=t, resolution_ns=max(1, math.ceil(info.resolution * 1e9 - 1e-6)),
                         implementation=info.implementation)
        except ValueError:                        # journal closed by stop
            pass

    def _bg(self, msg, raw):
        rid = msg.get("request_id")
        if not request_id_ok(rid):
            return self.reject(msg, raw, "request_id", 400)
        keys = s34._keys_of(msg)
        token = object()
        with self.rlock:
            t0 = time.perf_counter_ns()
            self._queue("accept", token, {"request_id": rid, **keys, "read_perf_ns": t0}, 2)
        with self.lock:
            delay = self.delays.pop(rid, 0)
        if delay:
            time.sleep(delay / 1000)
        held = time.perf_counter_ns() - t0

        def after(written: bool, replied_ns: int):
            self.records.put(("answer", token, {"request_id": rid, "delay_ms": delay, "held_ns": held, **keys,
                                                "reply_written": written, "replied_perf_ns": replied_ns}))
        return sc.AfterReply({"status": "ok", "request_id": rid}, after)

    def _count(self, msg, raw):
        why = check_count(msg)
        if why:
            return self.reject(msg, raw, why, 400)
        with self.lock:
            if msg["count_id"] in self.count_ids:
                return self.reject(msg, raw, "count_id repeated", 409)
            self.count_ids.add(msg["count_id"])
        token = {"done": threading.Event(), "record": None}
        fields = {"run_id": msg["run_id"], "block": msg["block"], "count_id": msg["count_id"]}
        with self.rlock:
            t = time.perf_counter_ns()
            # owed: the count record and, after the reply, its count_answer record
            self._queue("count", token, {**fields, "request_perf_ns": t, "message_sha256": sc.sha256_text(raw)}, 2)
        if not token["done"].wait(COUNT_REPLY_TIMEOUT_S) or token["record"] is None:
            with self.owed:                       # no count_answer will follow (no AfterReply)
                self.pending[0] -= 1
                self.owed.notify_all()
            if token["record"] is None and token["done"].is_set():
                return {"status": "closed", "clock_id": self.j.clock_id, **fields}
            return {"status": 503, "error": "count record not written in time", "clock_id": self.j.clock_id, **fields}
        rec = token["record"]

        def after(written: bool, replied_ns: int):
            self.records.put(("count_answer", None, {**fields, "count_seq": rec["seq"], "reply_written": written,
                                                     "replied_perf_ns": replied_ns}))
        return sc.AfterReply({"status": "ok", "clock_id": self.j.clock_id, **fields, "count_seq": rec["seq"],
                              "accepts": rec["accepts"], "window_ns": rec["window_ns"], "request_perf_ns": t}, after)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="service_v38")
    ap.add_argument("--journal-dir", required=True)
    ap.add_argument("--mode", required=True)
    ap.add_argument("--bind")
    ap.add_argument("--host-label")
    args = ap.parse_args(argv)
    sc.FORMAT = FORMAT_V38           # this process only
    mode = sc.check_mode(args.mode)
    label = sc.host_label_from(args.host_label)
    jdir = Path(args.journal_dir)
    if not jdir.is_dir():
        raise SystemExit("journal directory does not exist")
    sc.require_fresh_dir(jdir, ROLE)
    bind = sc.addr_from(args.bind, "STAND_BIND", f"{sc.LOCAL_HOST}:0")
    node = Service(jdir, mode, label=label)
    server = sc.serve(bind, node.handle, on_ready=node.open_journal)
    wt = threading.Thread(target=node.writer, daemon=True)
    wt.start()
    try:
        server.serve_forever(poll_interval=0.05)
    finally:
        server.server_close()
        node.finish()        # every record owed is written before the close record (else close names how many)
        node.records.put(None)
        wt.join(timeout=2.0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
