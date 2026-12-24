"""Scheduled client of one task, version 3.1: sends its messages directly to the recipient.

    python -X utf8 -B client_v3.py --journal FILE --mode MODE [--host-label LABEL]

Reads one JSON line from stdin (task specification from the coordinator):
  {"recipient": "HOST:PORT", "ids": {run_id, block, session, task, operation}, "lease",
   "tick_ms", "items": [{"tick", "action": "attempt"|"renew"|"probe", "part", "payload"}]}
prints 'READY', waits for the line 'GO'; tick k is at GO + k * tick_ms on this process's
perf_counter.  Items of one tick are sent in the listed order.  The journal records what was sent
and the recipient's acknowledgement; it is context only: every outcome is taken from the
recipient's journal; the recount checks that every acknowledgement (ack_seq on recipient_clock_id)
names a recipient record of the same task and kind.  No address is recorded.  Version 3.3: when it
ends the client prints 'DONE {"clock_id", "last_seq"}', the boundary of its journal.  Version 3.4:
its done or abort record is a boundary and the DONE line also carries from_bytes, to_bytes,
previous_chain_sha256 and chain_sha256 of the segment it closes (stand_common_v3).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import stand_common_v3 as sc  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--journal", required=True)
    ap.add_argument("--mode", required=True)
    ap.add_argument("--host-label")
    args = ap.parse_args(argv)
    label = sc.host_label_from(args.host_label)
    line = sys.stdin.readline()
    spec = json.loads(line)
    ids = spec["ids"]
    recipient = sc.parse_addr(spec["recipient"])
    lease = spec["lease"]
    tick_ns = int(spec["tick_ms"]) * 1_000_000
    j = sc.Journal(args.journal, "client", args.mode, host_label=label)
    spec_wo_addr = {k: v for k, v in spec.items() if k != "recipient"}
    j.write("ready", **ids, spec_sha256=hashlib.sha256(
        json.dumps(spec_wo_addr, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest())
    sys.stdout.write("READY\n")
    sys.stdout.flush()
    if sys.stdin.readline().strip() != "GO":
        last, b = j.write_boundary("abort", **ids)
        j.close()
        _report_end(j, last, b)
        return 3
    t0 = j.write("go", **ids)["perf_ns"]
    items = sorted(enumerate(spec["items"]), key=lambda x: (int(x[1]["tick"]), x[0]))
    for n, (_, item) in enumerate(items, 1):
        tick = int(item["tick"])
        sc.sleep_until_perf(t0 + tick * tick_ns)
        action = item["action"]
        if action == "renew":
            msg = {"type": "renew", **ids, "tick": tick}
        elif action == "probe":
            msg = {"type": "probe", **ids, "part": int(item["part"]), "probe_id": f"{ids['task']}:{n}"}
        else:
            msg = {"type": "attempt", **ids, "tick": tick, "part": int(item["part"]), "lease": lease,
                   "payload": item["payload"]}
        sent = j.write("send", **ids, tick=tick, action=action, part=item.get("part"),
                       payload_sha256=hashlib.sha256(item["payload"].encode("utf-8")).hexdigest()
                       if action == "attempt" else None)
        try:
            reply = sc.call(recipient, msg, timeout=1.0)
            status = reply.get("status") if reply else "no_reply"
        except OSError as exc:
            reply, status = None, f"connection:{type(exc).__name__}"
        if action == "renew" and reply and reply.get("status") == 200:
            lease = reply["lease"]
        j.write("answer", **ids, tick=tick, action=action, part=item.get("part"), status=status,
                ack_seq=reply.get("ack_seq") if reply else None,
                recipient_clock_id=reply.get("clock_id") if reply else None, send_seq=sent["seq"])
    last, b = j.write_boundary("done", **ids)
    j.close()
    _report_end(j, last, b)
    return 0


def _report_end(j, last: dict, digest: dict) -> None:
    """Version 3.3 (Codex message 38): the boundary of this journal, reported to the coordinator when the
    client ends: its clock_id and the seq of its last record (the journal is already closed); version 3.4:
    with the chain digest of the segment that record closes."""
    sys.stdout.write("DONE " + json.dumps({"clock_id": j.clock_id, "last_seq": last["seq"], **digest}) + "\n")
    sys.stdout.flush()


if __name__ == "__main__":
    raise SystemExit(main())
