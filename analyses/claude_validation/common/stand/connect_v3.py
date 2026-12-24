"""Connectivity check between the version-3.1 programs, run on the coordinator's host first.

    python3 -X utf8 -B connect_v3.py --mode MODE
    (addresses from STAND_RECIPIENT_ADDR, STAND_METER_ADDR, STAND_SERVICE_ADDR or from
     --recipient/--meter/--service HOST:PORT; placement from --placement or STAND_PLACEMENT, optional)

Checks, without writing any journal record: the coordinator reaches the recipient, the meter and
the service ('hello'; role and mode as expected); the meter reaches the service ('ping_service'
sent to the running meter, which calls the service's 'hello' itself).  Clients run on the
coordinator's host and use the same path to the recipient as the coordinator's 'hello'.  Prints
one JSON line (roles, clock_id, Python version, clock resolutions, round trip on this host's
perf_counter, host label; no address) and exits 0 only if every check passed.  If a placement is
given, every node must report the host label the placement declares for its role.  Version 3.4:
each node's clock_source (boot id, clocksource) is printed, so the operator sees before a run which
nodes share one kernel boot.
"""
from __future__ import annotations

import argparse
import json
import os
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
    ap.add_argument("--placement")
    a = ap.parse_args(argv)
    text = a.placement or os.environ.get("STAND_PLACEMENT")
    placement = sc.parse_placement(text) if text else None
    out = {"mode": a.mode, "python": sys.version.split()[0], "nodes": {}, "ok": True, "placement": placement}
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
                             "monotonic_implementation": r["clocks"]["monotonic"]["implementation"],
                             "host_label": r.get("host_label"),
                             # version 3.4: the kernel boot and clock source the node reports (or null + reason)
                             "clock_source": r.get("clock_source")})
                item["ok"] = (r.get("role") == role and r.get("mode") == a.mode and r.get("format") == sc.FORMAT
                              and (placement is None or r.get("host_label") == placement[role]))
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
