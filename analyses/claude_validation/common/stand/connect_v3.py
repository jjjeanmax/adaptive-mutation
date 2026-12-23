"""Connectivity check between the version-3 programs, run on the coordinator's host first.

    python3 -X utf8 -B connect_v3.py --mode MODE
    (addresses from STAND_RECIPIENT_ADDR, STAND_METER_ADDR, STAND_SERVICE_ADDR or from
     --recipient/--meter/--service HOST:PORT)

Checks, without writing any journal record: the coordinator reaches the recipient, the meter and
the service ('hello'; role and mode as expected); the meter reaches the service ('ping_service'
sent to the running meter, which calls the service's 'hello' itself).  Clients run on the
coordinator's host and use the same path to the recipient as the coordinator's 'hello'.  Prints
one JSON line (roles, clock_id, Python version, clock resolutions, round trip on this host's
perf_counter; no address) and exits 0 only if every check passed.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import stand_common_v3 as sc  # noqa: E402

ENV = {"recipient": "STAND_RECIPIENT_ADDR", "meter": "STAND_METER_ADDR", "service": "STAND_SERVICE_ADDR"}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", required=True, choices=sorted(sc.MODES))
    for r in ENV:
        ap.add_argument(f"--{r}")
    a = ap.parse_args(argv)
    out = {"mode": a.mode, "python": sys.version.split()[0], "nodes": {}, "ok": True}
    addrs = {}
    for role, env in ENV.items():
        item = {"ok": False}
        try:
            addrs[role] = sc.addr_from(getattr(a, role), env)
            t = time.perf_counter_ns()
            r = sc.call(addrs[role], {"type": "hello"}, timeout=3.0)
            item["rtt_ns"] = time.perf_counter_ns() - t
            if r:
                item.update({"role": r.get("role"), "mode": r.get("mode"), "clock_id": r.get("clock_id"),
                             "python": r.get("python"), "format": r.get("format"),
                             "perf_resolution_ns": r["clocks"]["perf_counter"]["resolution_ns"],
                             "monotonic_resolution_ns": r["clocks"]["monotonic"]["resolution_ns"],
                             "monotonic_implementation": r["clocks"]["monotonic"]["implementation"]})
                item["ok"] = r.get("role") == role and r.get("mode") == a.mode and r.get("format") == sc.FORMAT
        except (SystemExit, OSError, ValueError, KeyError) as exc:
            item["error"] = type(exc).__name__
        out["nodes"][role] = item
        out["ok"] = out["ok"] and item["ok"]
    item = {"ok": False}
    if "meter" in addrs:
        try:
            r = sc.call(addrs["meter"], {"type": "ping_service"}, timeout=5.0)
            item = {"ok": bool(r and r.get("service_ok")), "service_mode": (r or {}).get("service_mode"),
                    "rtt_ns": (r or {}).get("rtt_ns"), "error": (r or {}).get("error")}
        except OSError as exc:
            item["error"] = type(exc).__name__
    out["meter_to_service"] = item
    out["ok"] = out["ok"] and item["ok"]
    print(json.dumps(out, ensure_ascii=False, sort_keys=True))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
