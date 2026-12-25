"""Launcher of the load meter of version 3.4 in format stand-v3.8 (pilot 76): the unchanged node_v3.py --role meter
with the journal format stand-v3.8 and the identifier rule of 3.6 (the two tasks of a block share their session).

    python -X utf8 -B as_v38.py node_v3.py --role meter --mode controls-3500 --journal-dir DIR --service HOST:PORT ...

As as_v36.py: only the constant stand_common_v3.FORMAT and the two functions adapter_v3.check_block and
adapter_v3.check_exchange (adapter_v36.install) are replaced, in the memory of this process; no file of version 3.4,
3.5 or 3.6 is changed.  In version 3.8 the recipient, the delivery service and the clients are programs of their own
(recipient_v38, service_v38, client_v38); only the meter of 3.4 runs through this launcher, so any other role is
refused.
"""
from __future__ import annotations

import runpy
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import adapter_v36 as ad36  # noqa: E402
import stand_common_v3 as sc  # noqa: E402

FORMAT_V38 = "stand-v3.8"
PROGRAM = "node_v3.py"


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) < 3 or Path(argv[0]).name != PROGRAM or argv[1:3] != ["--role", "meter"]:
        print(f"usage: as_v38.py {PROGRAM} --role meter ARGS...", file=sys.stderr)
        return 2
    program = HERE / PROGRAM
    sc.FORMAT = FORMAT_V38
    ad36.install()
    sys.argv = [str(program)] + argv[1:]
    runpy.run_path(str(program), run_name="__main__")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
