"""Minimal service answering background requests of the load meter.

    python -X utf8 -B service.py --journal FILE

Request {"type": "bg", "request_id": ..., <task identifiers>} -> {"status": "ok"}.
Control {"type": "delay", "request_id": ..., "delay_ms": 150} makes the answer to that one
request wait delay_ms (used by the scenario to produce one norm violation).
The answer is sent first and journaled afterwards, so the fsync of this journal is not part of
the latency the meter measures.  This journal is context only; evaluate.py does not use it.
"""
from __future__ import annotations

import argparse
import threading
import time

import stand_common as sc


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--journal", required=True)
    args = ap.parse_args()
    j = sc.Journal(args.journal, "service")
    delays: dict[str, int] = {}
    lock = threading.Lock()

    def handle(msg, server):
        kind = msg.get("type")
        if kind == "stop":
            sc.stop_server_later(server)
            return {"status": "ok"}
        if kind == "delay":
            with lock:
                delays[str(msg["request_id"])] = int(msg["delay_ms"])
            j.write("delay_set", request_id=str(msg["request_id"]), delay_ms=int(msg["delay_ms"]))
            return {"status": "ok"}
        if kind == "bg":
            rid = str(msg.get("request_id"))
            with lock:
                delay = delays.pop(rid, 0)
            if delay:
                time.sleep(delay / 1000)
            reply = {"status": "ok", "request_id": rid}
            # reply is written by the caller after we return; journal in a thread so it follows
            threading.Thread(target=j.write, args=("answer",),
                             kwargs={"request_id": rid, "delay_ms": delay}, daemon=True).start()
            return reply
        return {"status": "error", "error": "type"}

    server = sc.serve(handle, on_ready=lambda port: j.write("start", port_kind="ephemeral"))
    try:
        server.serve_forever(poll_interval=0.05)
    finally:
        server.server_close()
        time.sleep(0.2)  # let pending answer records finish
        j.write("close")
        j.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
