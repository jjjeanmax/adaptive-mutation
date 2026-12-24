"""Control estimator for the isolation check (NOT an estimator under test): deliberately not isolated.

Run: python -I -B stub_merged.py PATH_TO_LIVE92   (the live92.py of the private copy of 1009228)

Speaks the line protocol of live92.py --stream and uses the real live92.Block of the private copy, but merges all
tasks of a session into one scope: the c-th line of a session becomes window c of one task 'merged000000' with its
events shifted by (c - window) * 200 ms. One task alone gives exactly what live92 gives; two interleaved tasks share
one history. Used only to show that the comparison of run64/compare64 detects a dependence between task histories.
"""
import sys
from pathlib import Path

live = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(live.parent))
import live92  # noqa: E402
from phase_replay.blind_windows import CUT, pack, parse  # noqa: E402

block = live92.Block()
out = sys.stdout.buffer
out.write(pack({'ready': live92.PIN}))
out.flush()
count = {}
for raw in sys.stdin.buffer:
    row = parse(raw)
    s = row['session']
    c = count[s] = count.get(s, 0) + 1
    shift = (c - row['window']) * CUT
    ev = [dict(e, received_ns=e['received_ns'] + shift, occurred_ns=e['occurred_ns'] + shift) for e in row['events']]
    merged = dict(session=s, task='merged000000', window=c, sources=row['sources'], events=ev)
    ans = parse(block.answer(pack(merged)))
    out.write(pack(dict(session=s, task=row['task'], window=row['window'], answers=ans['answers'])))
    out.flush()
