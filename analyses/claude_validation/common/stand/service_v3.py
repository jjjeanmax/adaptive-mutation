"""Test service answering the background requests of the load meter, version 3.1.

    python -X utf8 -B node_v3.py --role service --mode MODE --journal-dir DIR [--bind HOST:PORT]
        [--host-label LABEL]
    (bind address also from STAND_BIND, host label from STAND_HOST_LABEL)

Request {"type": "bg", "request_id", <task identifiers>} -> {"status": "ok", "request_id"}.
Control {"type": "delay", "request_id", "delay_ms"} makes the answer to that one request wait
delay_ms (a test fault).  Version 3.3: {"type": "cut", "run_id", "block", "cut_id"} waits until
every record already owed is written, writes one 'cut' record and answers with its seq (the boundary
of this journal for that block).  The recount uses this journal only to confirm that every request
the meter recorded as answered 'ok' was answered by the service (no reading of this clock is
compared with the meter's).

Version 3.4 (Codex message 52): the record of the reception ('accept': request_id, the five task
and operation keys as received, read_perf_ns right after the line was parsed) is queued when the
line is read; the record of the answer ('answer': the same keys, accept_seq, reply_written,
replied_perf_ns after the reply line was flushed) is queued only after the reply was written to the
socket (sc.AfterReply).  Both records are written by one writer thread in queue order, so the
fsync of this journal is not part of the latency measured by the meter, an answer record always
follows its accept record, and "the answer was sent, then recorded" holds by construction.  The
count of owed records grows by two when the line is read, so a cut never overtakes an answer
already sent.  'segment' returns the bytes of a closed segment of a service journal.  A request_id
that does not have the form of a key (32 hex, or <task>:NNN) is recorded as 'invalid:' and its JSON
in ASCII, so no peer can put a value into the journal that cannot be written.
"""
from __future__ import annotations

import argparse
import json
import queue
import re
import sys
import threading
import time
from pathlib import Path

import stand_common_v3 as sc

ROLE = "service"
KEYS = ("run_id", "block", "session", "task", "operation")
_HEX32 = re.compile(r"[0-9a-f]{32}")


_REQUEST_ID = re.compile(r"[0-9a-f]{32}(:[0-9]{3})?")


def _keys_of(msg: dict) -> dict:
    """The five task and operation keys as received (32 lowercase hex), otherwise null."""
    return {k: (msg[k] if type(msg.get(k)) is str and _HEX32.fullmatch(msg[k]) else None) for k in KEYS}


def _request_id_of(msg: dict) -> str:
    """The request_id as received if it has the form of a key (planned: 32 hex; unplanned: <task>:<slot>);
    otherwise an ASCII replacement, so no peer can put a value into this journal that cannot be written."""
    rid = msg.get("request_id")
    if type(rid) is str and _REQUEST_ID.fullmatch(rid):
        return rid
    return "invalid:" + json.dumps(rid, ensure_ascii=True)[:200]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="service")
    ap.add_argument("--journal-dir", required=True)
    ap.add_argument("--mode", required=True)
    ap.add_argument("--bind")
    ap.add_argument("--host-label")
    args = ap.parse_args(argv)
    mode = sc.check_mode(args.mode)
    label = sc.host_label_from(args.host_label)
    jdir = Path(args.journal_dir)
    if not jdir.is_dir():
        raise SystemExit("journal directory does not exist")
    sc.require_fresh_dir(jdir, ROLE)
    bind = sc.addr_from(args.bind, "STAND_BIND", f"{sc.LOCAL_HOST}:0")
    delays: dict[str, int] = {}
    lock = threading.Lock()
    box: dict = {}
    owed = threading.Condition()     # records queued but not yet written (accept and answer of each request)
    pending = [0]
    records: queue.SimpleQueue = queue.SimpleQueue()
    accept_seq: dict = {}            # token of one request -> seq of its accept record

    def settle() -> bool:
        with owed:
            return owed.wait_for(lambda: pending[0] == 0, timeout=2.0)

    def writer():
        """The only writer of accept and answer records, in queue order."""
        while True:
            item = records.get()
            if item is None:
                return
            kind, token, fields = item
            try:
                j = box["j"]
                if kind == "accept":
                    accept_seq[token] = j.write("accept", **fields)["seq"]
                else:
                    a = accept_seq.pop(token, None)
                    if a is not None:            # its accept record could not be written (journal closed)
                        j.write("answer", **fields, accept_seq=a)
            except ValueError:                   # journal already closed by stop
                pass
            finally:
                with owed:
                    pending[0] -= 1
                    owed.notify_all()

    def handle(msg, raw, server):
        j = box["j"]
        kind = msg.get("type")
        if kind == "hello":
            return sc.hello(j, ROLE, label)
        if kind == "journals":
            return {"status": 200, "journals": sc.role_journals(jdir, ROLE)}
        if kind == "stop":
            out = {"status": "ok"}
            if msg.get("return_journals"):
                settle()         # every record owed is written first
                j.finish()
                out["journals"] = sc.role_journals(jdir, ROLE)
            sc.stop_server_later(server)
            return out
        if kind == "delay":
            rid = str(msg["request_id"])
            with lock:
                delays[rid] = int(msg["delay_ms"])
            j.write("delay_set", request_id=rid, delay_ms=int(msg["delay_ms"]))
            return {"status": "ok"}
        if kind == "bg":
            t0 = time.perf_counter_ns()          # right after the line was parsed
            rid = _request_id_of(msg)
            keys = _keys_of(msg)
            token = object()
            with owed:
                pending[0] += 2                  # its accept and its answer record are owed from now on
            records.put(("accept", token, {"request_id": rid, **keys, "read_perf_ns": t0}))
            with lock:
                delay = delays.pop(rid, 0)
            if delay:
                time.sleep(delay / 1000)
            held = time.perf_counter_ns() - t0

            def after(written: bool, replied_ns: int):
                records.put(("answer", token, {"request_id": rid, "delay_ms": delay, "held_ns": held, **keys,
                                               "reply_written": written, "replied_perf_ns": replied_ns}))
            return sc.AfterReply({"status": "ok", "request_id": rid}, after)
        if kind == "segment":     # version 3.4: bytes of a closed segment (not recorded)
            return sc.segment(jdir, ROLE, msg)
        if kind == "cut":       # version 3.3: boundary of this journal for one block (Codex message 38)
            return sc.cut(j, msg, settle=settle)
        return {"status": "error", "error": "type"}

    def on_ready(port):
        clock_id = sc.new_clock_id(ROLE)
        box["j"] = sc.Journal(jdir / f"{clock_id}.jsonl", ROLE, mode, clock_id=clock_id, host_label=label)

    server = sc.serve(bind, handle, on_ready=on_ready)
    wt = threading.Thread(target=writer, daemon=True)
    wt.start()
    try:
        server.serve_forever(poll_interval=0.05)
    finally:
        server.server_close()
        settle()         # every record owed is written before the close record
        box["j"].finish()
        records.put(None)
        wt.join(timeout=2.0)
    return 0


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    raise SystemExit(main())
