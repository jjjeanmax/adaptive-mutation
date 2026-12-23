"""Final recipient of task parts (one process per block).

    python -X utf8 -B recipient.py --journal FILE --run-id RUN --block BLOCK

Records only what it receives itself.  Events (all with clock_id, seq, mono_ns, wall_utc_ns,
run_id, block):
  start      process is listening
  open       a task is registered when it is reserved (side, session, task, operation, deadline rule)
  refusal    an attempt with a stale lease was answered 410 (tick, part)
  renewal    a new lease was issued (tick)
  part       a task part was received (part 1..3, tick, payload sha256 computed here)
  heartbeat  every 100 ms while the process observes (hb counter, number of open tasks)
  close      graceful stop
Nothing is recorded after a kill: the loss of observation is visible as the end of heartbeats.
"""
from __future__ import annotations

import argparse
import hashlib
import secrets
import threading
import time

import stand_common as sc

DEADLINE_NS = 3_000_000_000
DEADLINE_RULE = "delivered iff mono_ns(third distinct part) <= mono_ns(open) + 3000000000 on this recipient clock"
KEY_FIELDS = ("run_id", "block", "session", "task", "operation")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--journal", required=True)
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--block", required=True)
    ap.add_argument("--heartbeat-ms", type=int, default=100)
    args = ap.parse_args()

    j = sc.Journal(args.journal, "recipient")
    ident = {"run_id": args.run_id, "block": args.block}
    lock = threading.Lock()
    tasks: dict[tuple, dict] = {}
    stop = threading.Event()

    def key_of(msg):
        return tuple(str(msg.get(k)) for k in KEY_FIELDS)

    def ids(msg):
        return {k: msg[k] for k in KEY_FIELDS}

    def handle(msg, server):
        kind = msg.get("type")
        if kind == "stop":
            sc.stop_server_later(server)
            return {"status": 200}
        if msg.get("run_id") != args.run_id or msg.get("block") != args.block:
            return {"status": 404, "error": "foreign run or block"}
        k = key_of(msg)
        with lock:
            if kind == "open":
                if k in tasks:
                    return {"status": 409, "error": "already open"}
                if msg.get("side") not in ("regular", "additional"):
                    return {"status": 400, "error": "side"}
                rec = j.write("open", **ids(msg), side=msg["side"], deadline_ns=DEADLINE_NS,
                              deadline_rule=DEADLINE_RULE)
                tasks[k] = {"lease": str(msg["lease"]), "side": msg["side"]}
                return {"status": 200, "open_mono_ns": rec["mono_ns"], "clock_id": j.clock_id}
            t = tasks.get(k)
            if t is None:
                return {"status": 404, "error": "task not open"}
            if kind == "renew":
                t["lease"] = "lease-" + secrets.token_hex(4)
                j.write("renewal", **ids(msg), side=t["side"], tick=int(msg["tick"]))
                return {"status": 200, "lease": t["lease"]}
            if kind == "attempt":
                part, tick = int(msg["part"]), int(msg["tick"])
                if msg.get("lease") != t["lease"]:
                    j.write("refusal", **ids(msg), side=t["side"], tick=tick, part=part, status=410)
                    return {"status": 410}
                if part not in (1, 2, 3):
                    return {"status": 400, "error": "part"}
                payload = str(msg.get("payload", "")).encode("utf-8")
                j.write("part", **ids(msg), side=t["side"], tick=tick, part=part,
                        payload_sha256=hashlib.sha256(payload).hexdigest(), payload_bytes=len(payload))
                return {"status": 200}
        return {"status": 400, "error": "type"}

    def heartbeat():
        period = args.heartbeat_ms * 1_000_000
        t0 = time.monotonic_ns()
        n = 0
        while not stop.is_set():
            n += 1
            with lock:
                open_tasks = len(tasks)
            j.write("heartbeat", **ident, hb=n, open_tasks=open_tasks)
            sc.sleep_until(t0 + n * period)

    server = sc.serve(handle, on_ready=lambda port: j.write("start", **ident, port_kind="ephemeral"))
    hb = threading.Thread(target=heartbeat, daemon=True)
    hb.start()
    try:
        server.serve_forever(poll_interval=0.05)
    finally:
        stop.set()
        hb.join(timeout=1.0)
        server.server_close()
        j.write("close", **ident)
        j.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
