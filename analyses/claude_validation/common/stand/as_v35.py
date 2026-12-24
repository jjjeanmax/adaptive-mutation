"""Version 3.5 launcher: run an unchanged version-3.4 program (node_v3.py or client_v3.py) so that its journal and
its 'hello' carry the format string stand-v3.5.

    python -X utf8 -B as_v35.py node_v3.py --role recipient --mode controls-3500 --journal-dir DIR ...
    python -X utf8 -B as_v35.py client_v3.py --mode controls-3500 --journal FILE ...

Only the constant stand_common_v3.FORMAT is replaced, in the memory of this process; no file of version 3.4 is
changed.  Journal.write and hello read the constant when they run, so every record and every reply of the
program carries stand-v3.5.  A planned restart of the recipient starts its successor with sys.orig_argv, i.e.
through this launcher again.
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

FORMAT_V35 = "stand-v3.5"
PROGRAMS = ("node_v3.py", "client_v3.py")


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or Path(argv[0]).name not in PROGRAMS:
        print(f"usage: as_v35.py {{{','.join(PROGRAMS)}}} ARGS...", file=sys.stderr)
        return 2
    program = HERE / Path(argv[0]).name
    sc.FORMAT = FORMAT_V35
    sys.argv = [str(program)] + argv[1:]
    runpy.run_path(str(program), run_name="__main__")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
