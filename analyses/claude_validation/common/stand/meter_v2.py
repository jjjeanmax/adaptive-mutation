"""Separate load meter, version 2: background requests to the test service during each block.

    python -X utf8 -B node_v2.py --role meter --journal-dir DIR [--bind HOST:PORT] [--service HOST:PORT]
    (bind address also from STAND_BIND, service address from STAND_SERVICE_ADDR)

A 'block' message (adapter_v2) starts a block; the reply {"status": "done"} comes when it is over.
Slots n = 1..N are sent at block_open + (n-1) * period (N = duration // period + 1); in every slot
one request is sent for every task of the block, each in its own thread and connection.  The four
planned requests of a task use the request_id and slot declared by the coordinator; every other
request has the id "<task>:<slot>".  Latency = difference of perf_counter_ns readings of this
process around one request; its uncertainty is +/- the perf_counter resolution u of this process.
Class of a request: "exceeded" if status != ok or latency - u > 100 ms; "within" if
latency + u <= 100 ms; otherwise "indeterminate" (the reading cannot decide the 100 ms norm).
Events (journal <clock_id>.jsonl):
  block_open   run_id, block, tasks (with planned ids), period_ns, duration_ns, norm_ns,
               latency_uncertainty_ns; its perf_ns is the origin of the slot schedule
  request      request_id, planned, run_id, block, session, task, operation, req_seq (slot),
               sent_perf_ns, answered_perf_ns, latency_ns, latency_uncertainty_ns, status, class
  block_close  run_id, block, scheduled {task: N}
Control 'suppress' {"request_id"} is a test fault: that request is neither sent nor recorded
(a lost record); it still counts as scheduled.  No side or condition reaches this process.
"""
from __future__ import annotations

import argparse
import sys
import threading
import time
from pathlib import Path

import adapter_v2 as ad
import stand_common_v2 as sc

ROLE = "meter"
NORM_NS = 100_000_000


def classify(status: str, latency_ns: int, u: int) -> str:
    if status != "ok":
        return "exceeded"
    if latency_ns - u > NORM_NS:
        return "exceeded"
    if latency_ns + u <= NORM_NS:
        return "within"
    return "indeterminate"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="meter")
    ap.add_argument("--journal-dir", required=True)
    ap.add_argument("--bind")
    ap.add_argument("--service")
    ap.add_argument("--timeout-ms", type=int, default=1000)
    args = ap.parse_args(argv)
    jdir = Path(args.journal_dir)
    if not jdir.is_dir():
        raise SystemExit("journal directory does not exist")
    sc.require_fresh_dir(jdir, ROLE)
    bind = sc.addr_from(args.bind, "STAND_BIND", f"{sc.LOCAL_HOST}:0")
    service = sc.addr_from(args.service, "STAND_SERVICE_ADDR")
    suppressed: set[str] = set()
    box: dict = {}

    def one_request(run_id, block, t, slot, rid, planned):
        j = box["j"]
        u = j.perf_resolution_ns
        msg = {"type": "bg", "request_id": rid, "run_id": run_id, "block": block,
               "session": t["session"], "task": t["task"], "operation": t["operation"]}
        sent = time.perf_counter_ns()
        try:
            reply = sc.call(service, msg, timeout=args.timeout_ms / 1000)
            status = "ok" if reply and reply.get("status") == "ok" and reply.get("request_id") == rid else "bad_reply"
        except TimeoutError:
            status = "timeout"
        except OSError:
            status = "error"
        answered = time.perf_counter_ns()
        latency = answered - sent
        j.write("request", request_id=rid, planned=planned, run_id=run_id, block=block,
                session=t["session"], task=t["task"], operation=t["operation"], req_seq=slot,
                sent_perf_ns=sent, answered_perf_ns=answered, latency_ns=latency,
                latency_uncertainty_ns=u, status=status, **{"class": classify(status, latency, u)})

    def run_block(msg):
        j = box["j"]
        run_id, block, tasks = msg["run_id"], msg["block"], msg["tasks"]
        period = int(msg["period_ms"]) * 1_000_000
        duration = int(msg["duration_ms"]) * 1_000_000
        rec = j.write("block_open", run_id=run_id, block=block, tasks=tasks, period_ns=period,
                      duration_ns=duration, norm_ns=NORM_NS, latency_uncertainty_ns=j.perf_resolution_ns)
        t0 = rec["perf_ns"]
        n_slots = duration // period + 1
        planned = {t["task"]: {p["slot"]: p["request_id"] for p in t["planned"]} for t in tasks}
        threads = []
        for slot in range(1, n_slots + 1):
            sc.sleep_until_perf(t0 + (slot - 1) * period)
            for t in tasks:
                pid = planned[t["task"]].get(slot)
                rid = pid if pid is not None else f"{t['task']}:{slot:03d}"
                if rid in suppressed:
                    continue
                th = threading.Thread(target=one_request, args=(run_id, block, t, slot, rid, pid is not None),
                                      daemon=True)
                th.start()
                threads.append(th)
        for th in threads:
            th.join()
        j.write("block_close", run_id=run_id, block=block, scheduled={t["task"]: n_slots for t in tasks})

    def handle(msg, server):
        j = box["j"]
        kind = msg.get("type")
        if kind == "hello":
            return sc.hello(j, ROLE)
        if kind == "journals":
            return {"status": 200, "journals": sc.role_journals(jdir, ROLE)}
        if kind == "stop":
            out = {"status": "ok"}
            if msg.get("return_journals"):
                j.finish()
                out["journals"] = sc.role_journals(jdir, ROLE)
            sc.stop_server_later(server)
            return out
        if kind == "suppress":
            suppressed.add(str(msg["request_id"]))
            return {"status": "ok"}
        if kind == "block":
            why = ad.check_block(msg)
            if why:
                j.write("reject", kind="block", reason=why)
                return {"status": "refused", "error": why}
            run_block(msg)
            return {"status": "done"}
        return {"status": "error", "error": "type"}

    def on_ready(port):
        clock_id = sc.new_clock_id(ROLE)
        box["j"] = sc.Journal(jdir / f"{clock_id}.jsonl", ROLE, clock_id=clock_id)

    server = sc.serve(bind, handle, on_ready=on_ready)
    try:
        server.serve_forever(poll_interval=0.05)
    finally:
        server.server_close()
        box["j"].finish()
    return 0


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    raise SystemExit(main())
