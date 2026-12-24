"""Separate load meter, version 3.1: background requests to the test service during each block.

    python -X utf8 -B node_v3.py --role meter --mode MODE --journal-dir DIR [--bind HOST:PORT]
        [--service HOST:PORT] [--host-label LABEL] [--successor-of CLOCK]
    (bind address also from STAND_BIND, service address from STAND_SERVICE_ADDR, host label from
     STAND_HOST_LABEL)

A 'block' message (adapter_v3, exactly the wire56 form) registers a block.  The meter records
block_open, whose perf_ns t0 is the origin of the load window [t0, t0 + duration), and replies at
once with its readiness: {"status": "ready", "run_id", "block", "clock_id", "ready_ns" = t0}.
The window is the declared duration_ms, which must equal the window of the node's mode.

Schedule (fixed before any send, recorded in block_open): slot n is scheduled at
t0 + (n-1) * period.  Slots 1..W with W = ceil(duration / period) are scheduled inside the window;
slot W+1 is scheduled at or after the window end.  In every slot one request is sent for every
task, each in its own thread and connection.  The planned request of order k (request_ids[k-1])
is sent in slot PLANNED_SLOTS[k-1] = 3, 10, 17, 24 (internal adapter rule); every other request
has the key "<task>:<slot>".

Marks of one request (perf_counter of this process, version 3.1):
  scheduled_perf_ns     t0 + (slot-1) * period (the schedule)
  thread_perf_ns        first reading in the sending thread
  sent_perf_ns          reading taken at the real send: immediately before the connection to the
                        service is opened (after any injected send delay), i.e. when the first
                        packet of the request leaves
  request_line_perf_ns  immediately before the request line is written to the open connection
                        (null if the connection could not be opened)
  answered_perf_ns      after the reply line was read, or at the failure or the timeout
  and the record itself is written after answered_perf_ns, so
  scheduled <= thread <= sent <= request_line <= answered <= perf_ns of the record.
The record type follows the ACTUAL send: 'request' if t0 <= sent_perf_ns < t0 + duration, else
'request_outside_window'; scheduled_in_window (slot <= W) keeps the schedule separately, so a
request planned inside the window but sent after it is recorded as 'request_outside_window' with
scheduled_in_window = true.  A request sent inside the window is observed until its answer or the
declared timeout (answer_timeout_ns), also after the window end; block_close is written only after
every request of the block has been recorded.

Latency = answered_perf_ns - sent_perf_ns; u = the perf_counter resolution of this process.
class: "exceeded" if status != ok or latency - u > 100 ms, "within" if latency + u <= 100 ms,
else "indeterminate"; violation = true / false / null for these three classes.  The recount
recomputes all of this from the raw marks.

Other messages: session_check {run_id, block} records whether this meter's window of that block
is still open at the moment of the record (in_window, from the record's own perf_ns);
await_block_end waits for block_close; ping_service (connectivity check, not recorded) asks the
service for 'hello'.  Test faults: suppress {request_id} (that request is neither sent nor
recorded) and delay_send {request_id, delay_ms} (the sending thread waits until
scheduled_perf_ns + delay before it sends; recorded as send_delay_set).  No side or condition
reaches this process.

Version 3.4 (Codex message 52)
* dispatch: for every slot 1..W+1, after waiting for the scheduled moment and before any thread of
  the slot starts, one synchronous record names the request_ids whose threads start now
  (scheduled_perf_ns, request_ids; suppressed requests are not listed; written also when the list is
  empty).  Every request record carries dispatch_seq, the seq of that record.  So a request that
  reached the service has a dispatch record whenever this journal is whole, and "not dispatched"
  can be told apart from "record lost".  The dispatch write delays the start of the slot's threads
  (thread - scheduled, sent - scheduled), not the latency answered - sent.
* --successor-of CLOCK: a meter started after the meter CLOCK ended (test fault 'crash' of the
  coordinator's control); the directory may then hold meter journals only if CLOCK.jsonl is among
  them, and the start record names CLOCK in previous_clock_id (null for a first meter).
* Test fault {"type": "crash"}: the reply is sent, then the process ends after 50 ms without a
  close record (os._exit).
* 'segment' returns the bytes of a closed segment of a meter journal (not recorded).
"""
from __future__ import annotations

import argparse
import json
import os
import socket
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


def send_once(addr, msg: dict, timeout_ns: int, sent_ns: int):
    """One request on its own connection, started at sent_ns (already read by the caller).
    Returns (status, request_line_perf_ns or None, answered_perf_ns)."""
    end = sent_ns + timeout_ns
    line_ns = None
    try:
        with socket.create_connection(addr, timeout=timeout_ns / 1e9) as s:
            line_ns = time.perf_counter_ns()
            rest = end - line_ns
            if rest <= 0:
                raise TimeoutError
            s.settimeout(rest / 1e9)
            s.sendall((sc.dumps_line(msg) + "\n").encode("utf-8"))
            with s.makefile("r", encoding="utf-8", newline="\n") as f:
                raw = f.readline()
        answered = time.perf_counter_ns()
        reply = json.loads(raw) if raw else None
        ok = bool(reply and reply.get("status") == "ok" and reply.get("request_id") == msg["request_id"])
        return ("ok" if ok else "bad_reply"), line_ns, answered
    except TimeoutError:
        return "timeout", line_ns, time.perf_counter_ns()
    except (OSError, ValueError):
        return "error", line_ns, time.perf_counter_ns()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="meter")
    ap.add_argument("--journal-dir", required=True)
    ap.add_argument("--mode", required=True)
    ap.add_argument("--bind")
    ap.add_argument("--service")
    ap.add_argument("--host-label")
    ap.add_argument("--timeout-ms", type=int, default=1000)
    ap.add_argument("--successor-of")
    args = ap.parse_args(argv)
    mode = sc.check_mode(args.mode)
    label = sc.host_label_from(args.host_label)
    window_ms = sc.MODES[mode]
    period_ns = sc.PERIOD_MS * 1_000_000
    timeout_ns = int(args.timeout_ms) * 1_000_000
    jdir = Path(args.journal_dir)
    if not jdir.is_dir():
        raise SystemExit("journal directory does not exist")
    previous = args.successor_of
    if previous is None:
        sc.require_fresh_dir(jdir, ROLE)
    elif (not previous.startswith(ROLE + "-") or Path(previous).name != previous
          or not (jdir / f"{previous}.jsonl").is_file()):
        raise SystemExit(f"--successor-of: no journal {previous}.jsonl of a predecessor meter in the journal directory")
    bind = sc.addr_from(args.bind, "STAND_BIND", f"{sc.LOCAL_HOST}:0")
    service = sc.addr_from(args.service, "STAND_SERVICE_ADDR")
    suppressed: set[str] = set()
    send_delays: dict[str, int] = {}
    faults_lock = threading.Lock()
    blocks: dict[tuple, dict] = {}
    blocks_lock = threading.Lock()
    box: dict = {}

    def one_request(st, t, slot, rid, order, dispatch_seq):
        thread_ns = time.perf_counter_ns()
        j = box["j"]
        u = j.perf_resolution_ns
        t0, dur = st["t0"], st["duration_ns"]
        scheduled = t0 + (slot - 1) * period_ns
        with faults_lock:
            delay_ms = send_delays.pop(rid, 0)
        if delay_ms:
            sc.sleep_until_perf(scheduled + delay_ms * 1_000_000)
        msg = {"type": "bg", "request_id": rid, "run_id": st["run_id"], "block": st["block"],
               "session": t["session"], "task": t["task"], "operation": t["operation"]}
        sent = time.perf_counter_ns()                  # the real send: the connection starts now
        status, line_ns, answered = send_once(service, msg, timeout_ns, sent)
        latency = answered - sent
        cls = classify(status, latency, u)
        event = "request" if t0 <= sent < t0 + dur else "request_outside_window"
        j.write(event, request_id=rid, planned=order is not None, planned_order=order, run_id=st["run_id"],
                block=st["block"], session=t["session"], task=t["task"], operation=t["operation"], req_seq=slot,
                scheduled_in_window=slot <= st["window_slots"], scheduled_perf_ns=scheduled,
                thread_perf_ns=thread_ns, sent_perf_ns=sent, request_line_perf_ns=line_ns,
                answered_perf_ns=answered, latency_ns=latency, latency_uncertainty_ns=u, status=status,
                violation=VIOLATION[cls], dispatch_seq=dispatch_seq, **{"class": cls})

    def run_block(st):
        j = box["j"]
        tasks, t0 = st["tasks"], st["t0"]
        threads = []
        for slot in range(1, st["window_slots"] + 2):
            scheduled = t0 + (slot - 1) * period_ns
            sc.sleep_until_perf(scheduled)
            start = []
            for t in tasks:
                order = None
                for k, s in enumerate(sc.PLANNED_SLOTS, 1):
                    if s == slot:
                        order = k
                rid = t["request_ids"][order - 1] if order is not None else ad.unplanned_key(t["task"], slot)
                with faults_lock:
                    if rid in suppressed:
                        continue
                start.append((t, rid, order))
            # version 3.4: the requests whose threads start now, recorded before any of them starts
            d = j.write("dispatch", run_id=st["run_id"], block=st["block"], slot=slot, scheduled_perf_ns=scheduled,
                        request_ids=[rid for _, rid, _ in start])
            for t, rid, order in start:
                th = threading.Thread(target=one_request, args=(st, t, slot, rid, order, d["seq"]), daemon=True)
                th.start()
                threads.append(th)
        for th in threads:          # observe every request until its answer or its timeout
            th.join()
        rec = j.write("block_close", run_id=st["run_id"], block=st["block"],
                      scheduled={t["task"]: st["window_slots"] for t in tasks},
                      outside_scheduled={t["task"]: 1 for t in tasks})
        st["close_seq"] = rec["seq"]
        st["closed"].set()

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
                j.finish()
                out["journals"] = sc.role_journals(jdir, ROLE)
            sc.stop_server_later(server)
            return out
        if kind == "crash":     # version 3.4 test fault: end without a close record after the reply left
            def die():
                time.sleep(0.05)
                os._exit(0)
            threading.Thread(target=die, daemon=True).start()
            return {"status": "ok", "clock_id": j.clock_id}
        if kind == "segment":   # version 3.4: bytes of a closed segment (not recorded)
            return sc.segment(jdir, ROLE, msg)
        if kind == "suppress":
            with faults_lock:
                suppressed.add(str(msg["request_id"]))
            return {"status": "ok"}
        if kind == "delay_send":
            rid, d = str(msg["request_id"]), int(msg["delay_ms"])
            if d <= 0:
                return {"status": "error", "error": "delay_ms"}
            with faults_lock:
                send_delays[rid] = d
            j.write("send_delay_set", request_id=rid, delay_ms=d)
            return {"status": "ok"}
        if kind == "ping_service":
            t = time.perf_counter_ns()
            try:
                r = sc.call(service, {"type": "hello"}, timeout=3.0)
                ok = bool(r and r.get("role") == "service" and r.get("mode") == mode)
                return {"status": "ok", "service_ok": ok, "service_clock_id": (r or {}).get("clock_id"),
                        "service_mode": (r or {}).get("mode"), "service_host_label": (r or {}).get("host_label"),
                        "rtt_ns": time.perf_counter_ns() - t}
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
                              latency_uncertainty_ns=j.perf_resolution_ns, answer_timeout_ns=timeout_ns,
                              message_sha256=sc.sha256_text(raw))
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
        if kind == "cut":       # version 3.3: boundary of this journal for one block (Codex message 38)
            return sc.cut(j, msg)
        return {"status": "error", "error": "type"}

    def on_ready(port):
        clock_id = sc.new_clock_id(ROLE)
        box["j"] = sc.Journal(jdir / f"{clock_id}.jsonl", ROLE, mode, clock_id=clock_id,
                              window_ns=window_ms * 1_000_000, period_ns=period_ns, norm_ns=NORM_NS,
                              planned_slots=list(sc.PLANNED_SLOTS), answer_timeout_ns=timeout_ns,
                              previous_clock_id=previous, host_label=label)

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
