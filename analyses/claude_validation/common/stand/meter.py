"""Separate load meter: background requests to service.py during each block.

    python -X utf8 -B meter.py --journal FILE --service-port PORT

Control {"type": "block", "run_id", "block", "tasks": [{"side","session","task","operation"}],
"duration_ms"} starts a block; the reply {"status": "done"} comes when the block is over.
For every task of the block a background request is sent every period_ms (default 100), each in
its own thread and connection, so a slow answer does not shift the next request.
Events (clock_id, seq, mono_ns, wall_utc_ns on the meter's own clock):
  block_open   run_id, block, tasks, period_ns, duration_ns
  request      request_id, run_id, block, session, task, operation, side, req_seq,
               sent_mono_ns, answered_mono_ns, latency_ns, status, violation
               (violation = status != "ok" or latency_ns > 100 ms)
  block_close  run_id, block, issued {task: n}
"""
from __future__ import annotations

import argparse
import threading
import time

import stand_common as sc

NORM_NS = 100_000_000
KEY_FIELDS = ("session", "task", "operation")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--journal", required=True)
    ap.add_argument("--service-port", type=int, required=True)
    ap.add_argument("--period-ms", type=int, default=100)
    ap.add_argument("--timeout-ms", type=int, default=1000)
    args = ap.parse_args()
    j = sc.Journal(args.journal, "meter")

    def one_request(run_id, block, t, n):
        rid = f"{run_id}/{block}/{t['side']}/{n:03d}"
        msg = {"type": "bg", "request_id": rid, "run_id": run_id, "block": block,
               **{k: t[k] for k in KEY_FIELDS}}
        sent = time.monotonic_ns()
        try:
            reply = sc.call(args.service_port, msg, timeout=args.timeout_ms / 1000)
            status = "ok" if reply and reply.get("status") == "ok" and reply.get("request_id") == rid else "bad_reply"
        except TimeoutError:
            status = "timeout"
        except OSError:
            status = "error"
        answered = time.monotonic_ns()
        latency = answered - sent
        j.write("request", request_id=rid, run_id=run_id, block=block,
                **{k: t[k] for k in KEY_FIELDS}, side=t["side"], req_seq=n,
                sent_mono_ns=sent, answered_mono_ns=answered, latency_ns=latency,
                status=status, violation=(status != "ok") or (latency > NORM_NS))

    def run_block(msg):
        run_id, block, tasks = msg["run_id"], msg["block"], msg["tasks"]
        period = args.period_ms * 1_000_000
        duration = int(msg["duration_ms"]) * 1_000_000
        j.write("block_open", run_id=run_id, block=block, tasks=tasks,
                period_ns=period, duration_ns=duration)
        t0 = time.monotonic_ns()
        threads, issued, n = [], {t["task"]: 0 for t in tasks}, 0
        while True:
            at = t0 + n * period
            if at - t0 > duration:
                break
            sc.sleep_until(at)
            n += 1
            for t in tasks:
                issued[t["task"]] += 1
                th = threading.Thread(target=one_request, args=(run_id, block, t, n), daemon=True)
                th.start()
                threads.append(th)
        for th in threads:
            th.join()
        j.write("block_close", run_id=run_id, block=block, issued=issued)

    def handle(msg, server):
        kind = msg.get("type")
        if kind == "stop":
            sc.stop_server_later(server)
            return {"status": "ok"}
        if kind == "block":
            run_block(msg)
            return {"status": "done"}
        return {"status": "error", "error": "type"}

    server = sc.serve(handle, on_ready=lambda port: j.write("start", port_kind="ephemeral"))
    try:
        server.serve_forever(poll_interval=0.05)
    finally:
        server.server_close()
        j.write("close")
        j.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
