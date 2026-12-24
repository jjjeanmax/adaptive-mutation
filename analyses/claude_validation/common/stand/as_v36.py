"""Version 3.6 launcher (Codex message 69, item 2): run an unchanged version-3.4 program (node_v3.py or client_v3.py)
so that its journal and its 'hello' carry the format string stand-v3.6 and its wire checks follow the identifier rule
of 3.6 (two tasks of one block may share their session; adapter_v36).

    python -X utf8 -B as_v36.py node_v3.py --role meter --mode controls-3500 --journal-dir DIR ...
    python -X utf8 -B as_v36.py client_v3.py --mode controls-3500 --journal FILE ...

Only the constant stand_common_v3.FORMAT and the two functions adapter_v3.check_block and adapter_v3.check_exchange are
replaced, in the memory of this process; no file of version 3.4 or 3.5 is changed.  The meter (meter_v3.py) calls
ad.check_block when a block arrives, so the replaced function is the one it uses.  A planned restart of the
recipient starts its successor with sys.orig_argv, i.e. through this launcher again.
"""
from __future__ import annotations

import runpy
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import stand_common_v3 as sc  # noqa: E402
import adapter_v36 as ad36  # noqa: E402

FORMAT_V36 = ad36.FORMAT_V36
PROGRAMS = ("node_v3.py", "client_v3.py")


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or Path(argv[0]).name not in PROGRAMS:
        print(f"usage: as_v36.py {{{','.join(PROGRAMS)}}} ARGS...", file=sys.stderr)
        return 2
    program = HERE / Path(argv[0]).name
    sc.FORMAT = FORMAT_V36
    ad36.install()
    sys.argv = [str(program)] + argv[1:]
    runpy.run_path(str(program), run_name="__main__")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
