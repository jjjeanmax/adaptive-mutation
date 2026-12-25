"""Harmless background client of the delivery service, format stand-v3.8 (pilot 76, stage 1): requests 'bg' at a
declared rate.

    python -X utf8 -B background_v38.py --journal FILE --mode MODE [--host-label LABEL]

Reads one JSON line from stdin:
  {"service": "HOST:PORT", "ids": {run_id, block, session, task, operation}, "rate_per_s", "duration_ms",
   "timeout_ms"}
rate_per_s is an int 1..1000 (requests per second), duration_ms an int 1..600000, timeout_ms (optional, default 1000) an
int 1..10000; every identifier 32 lowercase hex.  The client prints 'READY', waits for the line 'GO' and then sends
request k = 1..N at GO + (k - 1) * period on its own perf_counter, period = 10^9 // rate_per_s ns (integer division,
recorded) and N = ceil(duration / period), each in its own thread and on its own connection (the send of
meter_v3.send_once, unchanged), so a slow answer does not shift the schedule.  A request is the message of the meter
{"type": "bg", "request_id", the five identifiers} with a fresh request_id (32 hex) and the identifiers declared for
this background client (not those of a task).

Journal (role background; it is context only, the forecast and its coverage are taken from the service journal):
  ready    the five identifiers, spec_sha256 (the specification without the address), rate_per_s, period_ns,
           duration_ms, requests_planned, answer_timeout_ns
  go       the five identifiers (perf_ns = origin of the schedule)
  request  one per request after its answer, timeout or failure: request_id, k, scheduled_perf_ns, sent_perf_ns,
           answered_perf_ns, status (ok, bad_reply, timeout, error)
  done     boundary record after every request was recorded: requests_sent, requests_ok; the DONE line on stdout
           carries clock_id, last_seq and the chain digest of the segment, as for a client (stand_common_v3)
  abort    boundary record when the line after READY is not GO
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import threading
import time
import uuid
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import adapter_v3 as ad  # noqa: E402
import client_v3 as c34  # noqa: E402  (_report_end; unchanged)
import meter_v3 as m34  # noqa: E402  (send_once; unchanged)
import stand_common_v3 as sc  # noqa: E402

FORMAT_V38 = "stand-v3.8"
ROLE = "background"
MAX_RATE = 1000
MAX_DURATION_MS = 600_000


def check_spec(spec) -> str | None:
    if type(spec) is not dict:
        return "specification is not an object"
    ids = spec.get("ids")
    if type(ids) is not dict or set(ids) != set(ad.TASK_IDS) or not all(map(ad.opaque, ids.values())):
        return "ids"
    rate, dur = spec.get("rate_per_s"), spec.get("duration_ms")
    if type(rate) is not int or not 1 <= rate <= MAX_RATE:
        return "rate_per_s"
    if type(dur) is not int or not 1 <= dur <= MAX_DURATION_MS:
        return "duration_ms"
    t = spec.get("timeout_ms", 1000)
    if type(t) is not int or not 1 <= t <= 10_000:
        return "timeout_ms"
    if type(spec.get("service")) is not str:
        return "service"
    return None


def schedule(rate_per_s: int, duration_ms: int) -> tuple[int, int]:
    """(period_ns, number of requests): period = 10^9 // rate; requests k with (k - 1) * period < duration."""
    period = 1_000_000_000 // rate_per_s
    n = -(-(duration_ms * 1_000_000) // period)
    return period, n


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="background_v38")
    ap.add_argument("--journal", required=True)
    ap.add_argument("--mode", required=True)
    ap.add_argument("--host-label")
    args = ap.parse_args(argv)
    sc.FORMAT = FORMAT_V38           # this process only
    label = sc.host_label_from(args.host_label)
    spec = json.loads(sys.stdin.readline())
    why = check_spec(spec)
    if why:
        raise SystemExit(f"background specification refused: {why}")
    ids = {k: spec["ids"][k] for k in ad.TASK_IDS}
    service = sc.parse_addr(spec["service"])
    timeout_ns = int(spec.get("timeout_ms", 1000)) * 1_000_000
    period, n = schedule(spec["rate_per_s"], spec["duration_ms"])
    j = sc.Journal(args.journal, ROLE, args.mode, host_label=label)
    spec_wo_addr = {k: v for k, v in spec.items() if k != "service"}
    j.write("ready", **ids, spec_sha256=hashlib.sha256(
        json.dumps(spec_wo_addr, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest(),
            rate_per_s=spec["rate_per_s"], period_ns=period, duration_ms=spec["duration_ms"], requests_planned=n,
            answer_timeout_ns=timeout_ns)
    sys.stdout.write("READY\n")
    sys.stdout.flush()
    if sys.stdin.readline().strip() != "GO":
        last, b = j.write_boundary("abort", **ids)
        j.close()
        c34._report_end(j, last, b)
        return 3
    cv = threading.Condition()
    count = {"outstanding": 0, "sent": 0, "ok": 0}

    def one(k: int, scheduled: int) -> None:
        try:
            rid = uuid.uuid4().hex
            msg = {"type": "bg", "request_id": rid, **ids}
            sent = time.perf_counter_ns()
            status, _, answered = m34.send_once(service, msg, timeout_ns, sent)
            j.write("request", **ids, request_id=rid, k=k, scheduled_perf_ns=scheduled, sent_perf_ns=sent,
                    answered_perf_ns=answered, status=status)
            with cv:
                count["sent"] += 1
                count["ok"] += status == "ok"
        finally:
            with cv:
                count["outstanding"] -= 1
                cv.notify_all()

    t0 = j.write("go", **ids)["perf_ns"]
    for k in range(1, n + 1):
        scheduled = t0 + (k - 1) * period
        sc.sleep_until_perf(scheduled)
        with cv:
            count["outstanding"] += 1
        threading.Thread(target=one, args=(k, scheduled), daemon=True).start()
    with cv:
        cv.wait_for(lambda: count["outstanding"] == 0, timeout=timeout_ns / 1e9 + 10)
        sent, ok = count["sent"], count["ok"]
    last, b = j.write_boundary("done", **ids, requests_sent=sent, requests_ok=ok)
    j.close()
    c34._report_end(j, last, b)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
