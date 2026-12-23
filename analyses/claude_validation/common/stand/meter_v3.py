"""Separate load meter, version 3: background requests to the test service during each block.

    python -X utf8 -B node_v3.py --role meter --mode MODE --journal-dir DIR [--bind HOST:PORT] [--service HOST:PORT]
    (bind address also from STAND_BIND, service address from STAND_SERVICE_ADDR)

A 'block' message (adapter_v3, exactly the wire56 form) registers a block.  The meter records
block_open, whose perf_ns t0 is the origin of the load window [t0, t0 + duration), and replies at
once with its readiness: {"status": "ready", "run_id", "block", "clock_id", "ready_ns" = t0}.
The window is the declared duration_ms, which must equal the window of the node's mode.

Schedule (fixed before any send, recorded in block_open): slot n is sent at t0 + (n-1) * period.
Slots 1..W with W = ceil(duration / period) lie inside the window ('request' records).  Slot W+1
is sent at or after the window end; it is kept as an additional record
('request_outside_window') and never belongs to the window totals.  In every slot one request is
sent for every task, each in its own thread and connection.  The planned request of order k
(request_ids[k-1]) is sent in slot PLANNED_SLOTS[k-1] = 3, 10, 17, 24 (internal adapter rule);
every other request has the key "<task>:<slot>".

Latency = answered_perf_ns - sent_perf_ns (two perf_counter readings of this process); u = the
perf_counter resolution of this process.  class: "exceeded" if status != ok or latency - u > 100 ms,
"within" if latency + u <= 100 ms, else "indeterminate"; violation = true / false / null for these
three classes.  The recount recomputes both from the raw marks.

Other messages: session_check {run_id, block} records whether this meter's window of that block
is still open at the moment of the record (in_window, from the record's own perf_ns);
await_block_end waits for block_close; ping_service (connectivity check, not recorded) asks the
service for 'hello'; suppress {request_id} is a test fault: that request is neither sent nor
recorded.  No side or condition reaches this process.
"""
from __future__ import annotations

import argparse
import sys
import threading
import time
from pathlib import Path

import adapter_v3 as ad
import stand_common_v3 as sc

ROLE = "meter"
NORM_NS = sc.NORM_MS * 1_000_000


def classify(status: str, latency_ns: int, u: int) -> str:
    if status != "ok":
        return "exceeded"
    if latency_ns - u > NORM_NS:
        return "exceeded"
    if latency_ns + u <= NORM_NS:
        return "within"
    return "indeterminate"


VIOLATION = {"exceeded": True, "within": False, "indeterminate": None}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="meter")
    ap.add_argument("--journal-dir", required=True)
    ap.add_argument("--mode", required=True)
    ap.add_argument("--bind")
    ap.add_argument("--service")
    ap.add_argument("--timeout-ms", type=int, default=1000)
    args = ap.parse_args(argv)
    mode = sc.check_mode(args.mode)
    window_ms = sc.MODES[mode]
    period_ns = sc.PERIOD_MS * 1_000_000
    jdir = Path(args.journal_dir)
    if not jdir.is_dir():
        raise SystemExit("journal directory does not exist")
    sc.require_fresh_dir(jdir, ROLE)
    bind = sc.addr_from(args.bind, "STAND_BIND", f"{sc.LOCAL_HOST}:0")
    service = sc.addr_from(args.service, "STAND_SERVICE_ADDR")
    suppressed: set[str] = set()
    blocks: dict[tuple, dict] = {}
    blocks_lock = threading.Lock()
    box: dict = {}

    def one_request(event, run_id, block, t, slot, rid, order):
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
        cls = classify(status, latency, u)
        j.write(event, request_id=rid, planned=order is not None, planned_order=order, run_id=run_id, block=block,
                session=t["session"], task=t["task"], operation=t["operation"], req_seq=slot,
                sent_perf_ns=sent, answered_perf_ns=answered, latency_ns=latency,
                latency_uncertainty_ns=u, status=status, violation=VIOLATION[cls], **{"class": cls})

    def run_block(st):
        j = box["j"]
        run_id, block, tasks, t0 = st["run_id"], st["block"], st["tasks"], st["t0"]
        threads = []
        for slot in range(1, st["window_slots"] + 2):
            sc.sleep_until_perf(t0 + (slot - 1) * period_ns)
            event = "request" if slot <= st["window_slots"] else "request_outside_window"
            for t in tasks:
                order = None
                for k, s in enumerate(sc.PLANNED_SLOTS, 1):
                    if s == slot:
                        order = k
                rid = t["request_ids"][order - 1] if order is not None else ad.unplanned_key(t["task"], slot)
                if rid in suppressed:
                    continue
                th = threading.Thread(target=one_request, args=(event, run_id, block, t, slot, rid, order), daemon=True)
                th.start()
                threads.append(th)
        for th in threads:
            th.join()
        rec = j.write("block_close", run_id=run_id, block=block,
                      scheduled={t["task"]: st["window_slots"] for t in tasks},
                      outside_scheduled={t["task"]: 1 for t in tasks})
        st["close_seq"] = rec["seq"]
        st["closed"].set()

    def handle(msg, raw, server):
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
        if kind == "ping_service":
            t = time.perf_counter_ns()
            try:
                r = sc.call(service, {"type": "hello"}, timeout=3.0)
                ok = bool(r and r.get("role") == "service" and r.get("mode") == mode)
                return {"status": "ok", "service_ok": ok, "service_clock_id": (r or {}).get("clock_id"),
                        "service_mode": (r or {}).get("mode"), "rtt_ns": time.perf_counter_ns() - t}
            except OSError as exc:
                return {"status": "ok", "service_ok": False, "error": type(exc).__name__}
        if kind == "block":
            why = ad.check_block(msg, window_ms)
            b = (msg.get("run_id"), msg.get("block"))
            with blocks_lock:
                if not why and b in blocks:
                    why = "block already registered"
                if why:
                    j.write("reject", kind="block", reason=why, message_sha256=sc.sha256_text(raw))
                    return {"status": "refused", "error": why}
                w = ad.window_slots(msg["duration_ms"], sc.PERIOD_MS)
                rec = j.write("block_open", run_id=msg["run_id"], block=msg["block"], tasks=msg["tasks"],
                              duration_ns=msg["duration_ms"] * 1_000_000, period_ns=period_ns, window_slots=w,
                              outside_slots=[w + 1], planned_slots=list(sc.PLANNED_SLOTS), norm_ns=NORM_NS,
                              latency_uncertainty_ns=j.perf_resolution_ns, message_sha256=sc.sha256_text(raw))
                st = {"run_id": msg["run_id"], "block": msg["block"], "tasks": msg["tasks"], "t0": rec["perf_ns"],
                      "duration_ns": msg["duration_ms"] * 1_000_000, "window_slots": w, "closed": threading.Event()}
                blocks[b] = st
            threading.Thread(target=run_block, args=(st,), daemon=True).start()
            return {"status": "ready", "run_id": msg["run_id"], "block": msg["block"], "clock_id": j.clock_id,
                    "ready_ns": rec["perf_ns"]}
        if kind in ("session_check", "await_block_end"):
            b = (msg.get("run_id"), msg.get("block"))
            with blocks_lock:
                st = blocks.get(b)
            if st is None:
                j.write("reject", kind=str(kind), reason="unknown block")
                return {"status": 404, "error": "unknown block"}
            if kind == "session_check":
                rec = j.write("session_check", run_id=b[0], block=b[1],
                              derive=lambda r: {"in_window": st["t0"] <= r["perf_ns"] < st["t0"] + st["duration_ns"]
                                                and not st["closed"].is_set()})
                return {"status": "ok", "run_id": b[0], "block": b[1], "clock_id": j.clock_id,
                        "check_seq": rec["seq"], "in_window": rec["in_window"]}
            timeout = min(max(int(msg.get("timeout_ms", 0)), 0), 120_000) / 1000
            if not st["closed"].wait(timeout):
                return {"status": "pending", "run_id": b[0], "block": b[1], "clock_id": j.clock_id}
            return {"status": "done", "run_id": b[0], "block": b[1], "clock_id": j.clock_id,
                    "close_seq": st["close_seq"]}
        return {"status": "error", "error": "type"}

    def on_ready(port):
        clock_id = sc.new_clock_id(ROLE)
        box["j"] = sc.Journal(jdir / f"{clock_id}.jsonl", ROLE, mode, clock_id=clock_id,
                              window_ns=window_ms * 1_000_000, period_ns=period_ns, norm_ns=NORM_NS,
                              planned_slots=list(sc.PLANNED_SLOTS))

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
