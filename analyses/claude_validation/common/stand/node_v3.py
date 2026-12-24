"""One stand node (version 3.1): recipient, load meter or test service, started on its own host.

    python3 -X utf8 -B node_v3.py --role recipient --mode MODE --journal-dir <new dir>
    python3 -X utf8 -B node_v3.py --role meter     --mode MODE --journal-dir <new dir>
    python3 -X utf8 -B node_v3.py --role service   --mode MODE --journal-dir <new dir>
    MODE = controls-3500 (controls C1-C7, window 3500 ms) or wire56-3300 (wire56 exchange, 3300 ms)

Addresses are never stored in the repository.  They are given at launch:
  STAND_BIND          address this node listens on, HOST:PORT (default 127.0.0.1 with an
                      ephemeral port); or --bind HOST:PORT
  STAND_SERVICE_ADDR  meter only: address of the test service; or --service HOST:PORT
  STAND_HOST_LABEL    label of this host as declared in the coordinator's placement (for example
                      INTERNAL, MTD-CONTROLLER, DMZ; never an address); or --host-label LABEL
--check prints the Python version, the clock information of this host and the mode as one JSON
line and, for the meter, whether the service answers 'hello' in the same mode; it starts no server
and writes no journal.  On start the node prints 'READY <port>' and writes the start record of its
journal (clock information, Python version, platform, mode, host label; no address).  Version 3.4:
--check also prints clock_source (kernel boot id and clocksource, or null with the reason).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import stand_common_v3 as sc  # noqa: E402

ROLES = ("recipient", "meter", "service")


def check(role: str, mode: str, label) -> int:
    out = {"role": role, "mode": mode, "window_ms": sc.MODES[mode], "python": sys.version.split()[0],
           "platform": sys.platform, "clocks": sc.clock_info(), "format": sc.FORMAT, "host_label": label,
           "clock_source": sc.clock_source()}
    ok = True
    if role == "meter":
        try:
            addr = sc.addr_from(None, "STAND_SERVICE_ADDR")
            reply = sc.call(addr, {"type": "hello"}, timeout=3.0)
            good = bool(reply and reply.get("role") == "service" and reply.get("mode") == mode)
            out["service_hello"] = {"ok": good, "service_mode": reply.get("mode") if reply else None,
                                    "service_host_label": reply.get("host_label") if reply else None,
                                    "service_clocks": reply.get("clocks") if reply else None}
        except (SystemExit, OSError) as exc:
            good = False
            out["service_hello"] = {"ok": False, "error": type(exc).__name__}
        ok = ok and good
    print(json.dumps(out, ensure_ascii=False, sort_keys=True))
    return 0 if ok else 1


def main(argv=None) -> int:
    if sys.version_info < (3, 10):
        raise SystemExit("Python 3.10 or newer is required (3.12 used for the stand)")
    ap = argparse.ArgumentParser(prog="node_v3")
    ap.add_argument("--role", required=True, choices=ROLES)
    ap.add_argument("--mode", required=True, choices=sorted(sc.MODES))
    ap.add_argument("--check", action="store_true")
    a, rest = ap.parse_known_args(argv)
    if a.check:
        lab = argparse.ArgumentParser(add_help=False)
        lab.add_argument("--host-label")
        return check(a.role, a.mode, sc.host_label_from(lab.parse_known_args(rest)[0].host_label))
    if a.role == "recipient":
        import recipient_v3 as m
    elif a.role == "meter":
        import meter_v3 as m
    else:
        import service_v3 as m
    return m.main(rest + ["--mode", a.mode])


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    raise SystemExit(main())
