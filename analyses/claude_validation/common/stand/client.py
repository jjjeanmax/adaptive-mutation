"""Scheduled client of one task: sends its attempts directly to recipient.py.

    python -X utf8 -B client.py --scenario FILE --block B --side S --run-id RUN
                                --recipient-port P --lease TOKEN --journal FILE

Prints 'READY' and waits for one line 'GO' on stdin; tick k is at GO + k * tick_ms on the
client's own clock.  Schedule items (from the scenario file):
  {"tick": k, "action": "attempt", "part": n}   send part n with the lease held now
  {"tick": k, "action": "renew"}                ask the recipient for a new lease
A task with "initial_lease": "stale" starts with an expired lease, so its first attempt is
refused with 410.  The client journal (send / answer) is context only: evaluate.py takes the
outcome from the recipient's journal, never from the client.
"""
from __future__ import annotations

import argparse
import json
import sys
import time

import stand_common as sc


def task_ids(run_id: str, block: str, side: str, operation: str) -> dict:
    return {"run_id": run_id, "block": block, "session": f"s-{block}-{side}",
            "task": f"{block}-{side}", "operation": operation}


def main() -> int:
    ap = argparse.ArgumentParser()
    for a in ("--scenario", "--block", "--side", "--run-id", "--lease", "--journal"):
        ap.add_argument(a, required=True)
    ap.add_argument("--recipient-port", type=int, required=True)
    args = ap.parse_args()
    with open(args.scenario, encoding="utf-8") as f:
        scen = json.load(f)
    block = next(b for b in scen["blocks"] if b["block"] == args.block)
    task = next(t for t in block["tasks"] if t["side"] == args.side)
    ids = task_ids(args.run_id, args.block, args.side, scen["operation"])
    lease = args.lease if task["initial_lease"] == "current" else "lease-stale"
    tick_ns = int(scen["tick_ms"]) * 1_000_000

    j = sc.Journal(args.journal, "client")
    j.write("ready", **ids, side=args.side)
    sys.stdout.write("READY\n")
    sys.stdout.flush()
    if sys.stdin.readline().strip() != "GO":
        j.write("abort", **ids)
        return 3
    t0 = time.monotonic_ns()
    j.write("go", **ids)
    for item in sorted(task["schedule"], key=lambda x: x["tick"]):
        tick = int(item["tick"])
        sc.sleep_until(t0 + tick * tick_ns)
        if item["action"] == "renew":
            msg = {"type": "renew", **ids, "tick": tick}
        else:
            part = int(item["part"])
            msg = {"type": "attempt", **ids, "tick": tick, "part": part, "lease": lease,
                   "payload": f"{ids['task']}:part{part}"}
        j.write("send", **ids, tick=tick, action=item["action"], part=item.get("part"))
        try:
            reply = sc.call(args.recipient_port, msg, timeout=1.0)
            status = reply.get("status") if reply else "no_reply"
        except OSError as exc:
            reply, status = None, f"connection:{type(exc).__name__}"
        if item["action"] == "renew" and reply and reply.get("status") == 200:
            lease = reply["lease"]
        j.write("answer", **ids, tick=tick, action=item["action"], part=item.get("part"), status=status)
    j.write("done", **ids)
    j.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
