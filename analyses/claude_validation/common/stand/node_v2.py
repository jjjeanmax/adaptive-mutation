"""One stand node (version 2): recipient, load meter or test service, started on its own host.

    python3 -X utf8 -B node_v2.py --role recipient --journal-dir <new dir>
    python3 -X utf8 -B node_v2.py --role meter     --journal-dir <new dir>
    python3 -X utf8 -B node_v2.py --role service   --journal-dir <new dir>

Addresses are never stored in the repository.  They are given at launch:
  STAND_BIND          address this node listens on, HOST:PORT (default 127.0.0.1 with an
                      ephemeral port); or --bind HOST:PORT
  STAND_SERVICE_ADDR  meter only: address of the test service; or --service HOST:PORT
--check prints the Python version and the clock information of this host as one JSON line and,
for the meter, whether the service answers 'hello'; it starts no server and writes no journal.
On start the node prints 'READY <port>' and writes the start record of its journal (clock
information, Python version, platform; no address).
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

import stand_common_v2 as sc  # noqa: E402

ROLES = ("recipient", "meter", "service")


def check(role: str) -> int:
    out = {"role": role, "python": sys.version.split()[0], "platform": sys.platform,
           "clocks": sc.clock_info(), "format": sc.FORMAT}
    if role == "meter":
        try:
            addr = sc.addr_from(None, "STAND_SERVICE_ADDR")
            reply = sc.call(addr, {"type": "hello"}, timeout=3.0)
            out["service_hello"] = {"ok": bool(reply and reply.get("role") == "service"),
                                    "service_clocks": reply.get("clocks") if reply else None}
        except (SystemExit, OSError) as exc:
            out["service_hello"] = {"ok": False, "error": type(exc).__name__}
    print(json.dumps(out, ensure_ascii=False, sort_keys=True))
    return 0


def main(argv=None) -> int:
    if sys.version_info < (3, 10):
        raise SystemExit("Python 3.10 or newer is required (3.12 used for the stand)")
    ap = argparse.ArgumentParser(prog="node_v2")
    ap.add_argument("--role", required=True, choices=ROLES)
    ap.add_argument("--check", action="store_true")
    a, rest = ap.parse_known_args(argv)
    if a.check:
        return check(a.role)
    if a.role == "recipient":
        import recipient_v2 as m
    elif a.role == "meter":
        import meter_v2 as m
    else:
        import service_v2 as m
    return m.main(rest)


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    raise SystemExit(main())
