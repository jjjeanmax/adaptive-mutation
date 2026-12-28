"""Derive and pin the projections from both sealed histories without references."""
import json
from pathlib import Path
import sys

import score256 as src
from score256 import HERE, a, c, check, s, verify_or_write
from phase_request_zone_agreement import variants

DEST = HERE/'forecasts256b.json'
ARMS = ('control', 'narrow', 'widen', 'combined')


def project():
    check(a.c.digest(c.DEST) == src.LOCK)
    full = json.loads(c.DEST.read_bytes())
    check(full['arms'] == list(c.ARMS) and full['pins'] == c.pins()
          and full['modes'] == list(c.MODES))
    fixed = s.sealed()['records']
    for tag, record in full['records'].items():
        measured = c.unpack(record)
        prior = s.cap.unpack(fixed.pop(tag))
        both = list(zip(measured, prior, strict=True))
        for kind in (('previous246', 'hidden') if tag.startswith('r08b/') else ('previous246',)):
            rows = []
            for new, old in both:
                base = old[0] if kind == 'previous246' else new[c.ARMS.index('base81')]
                check(variants(base) == (base,)*4)
                rows.append(variants(base, new[c.ARMS.index('rank81')],
                                      new[c.ARMS.index('coarse50')]))
            yield tag+'/'+kind, rows
    check(not fixed)


def capture():
    paths = (Path(__file__), HERE/'PLAN256B.md', a.LAB/'phase_request_zone_agreement.py')
    records = {tag:[len(rows), a.pin(bytes(v for row in rows for v in row))]
               for tag, rows in project()}
    return dict(pins={p.name:a.c.digest(p) for p in paths}, sources=[src.LOCK, s.LOCK],
                arms=list(ARMS), records=records, delivery=None, corporate=None)


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    print(verify_or_write(DEST, capture(), len(sys.argv) == 2))
