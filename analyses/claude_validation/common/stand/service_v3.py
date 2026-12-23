"""Test service answering the background requests of the load meter, version 3.1.

    python -X utf8 -B node_v3.py --role service --mode MODE --journal-dir DIR [--bind HOST:PORT]
        [--host-label LABEL]
    (bind address also from STAND_BIND, host label from STAND_HOST_LABEL)

Request {"type": "bg", "request_id", <task identifiers>} -> {"status": "ok", "request_id"}.
Control {"type": "delay", "request_id", "delay_ms"} makes the answer to that one request wait
delay_ms (a test fault).  The answer is sent first and recorded afterwards, so the fsync of this
journal is not part of the latency measured by the meter.  Version 3.3: {"type": "cut", "run_id",
"block", "cut_id"} waits until every answer already sent is recorded, writes one 'cut' record and
answers with its seq (the boundary of this journal for that block).  The recount uses this journal only to
confirm that every request the meter recorded as answered 'ok' was answered by the service (no
reading of this clock is compared with the meter's).
"""
from __future__ import annotations

import argparse
import sys
import threading
import time
from pathlib import Path

import stand_common_v3 as sc

ROLE = "service"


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
    owed = threading.Condition()     # answer records not yet written (an answer is sent before its record)
    pending = [0]

    def settle() -> bool:
        with owed:
            return owed.wait_for(lambda: pending[0] == 0, timeout=2.0)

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
                time.sleep(0.2)  # let pending answer records finish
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
            t0 = time.perf_counter_ns()
            rid = str(msg.get("request_id"))
            with lock:
                delay = delays.pop(rid, 0)
            if delay:
                time.sleep(delay / 1000)
            held = time.perf_counter_ns() - t0

            def record():
                try:
                    j.write("answer", request_id=rid, delay_ms=delay, held_ns=held)
                except ValueError:  # journal already closed by stop
                    pass
                finally:
                    with owed:
                        pending[0] -= 1
                        owed.notify_all()
            with owed:
                pending[0] += 1
            threading.Thread(target=record, daemon=True).start()
            return {"status": "ok", "request_id": rid}
        if kind == "cut":       # version 3.3: boundary of this journal for one block (Codex message 38)
            return sc.cut(j, msg, settle=settle)
        return {"status": "error", "error": "type"}

    def on_ready(port):
        clock_id = sc.new_clock_id(ROLE)
        box["j"] = sc.Journal(jdir / f"{clock_id}.jsonl", ROLE, mode, clock_id=clock_id, host_label=label)

    server = sc.serve(bind, handle, on_ready=on_ready)
    try:
        server.serve_forever(poll_interval=0.05)
    finally:
        server.server_close()
        time.sleep(0.2)  # let pending answer records finish
        box["j"].finish()
    return 0


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    raise SystemExit(main())
