"""Sharp lower bounds for perturbing conditional decisions on the frozen replay.

Each fault changes one response, never history. A worst case is attainable if
enough positions whose assignment is invariant can be changed independently.
Extrema for different criteria are never assumed to occur simultaneously.
"""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import score232e as s
from score232e import HERE, a, b, h, check, verify_or_write, MODES

DEST = HERE/'limits232f.json'


def effect(row, lane, phase):
    truth = 1 << phase
    actual, other = row.choose(lane), row.choose(1-lane)
    both = row.choose()
    check(both == actual | other)
    return dict(known=1, swap_loss=int(actual == truth and other != truth),
                swap_exclusion=int(bool(actual & truth) and not other & truth),
                union_loss=int(actual == truth and both != truth),
                all_loss=int(actual == truth))


def bound(limit, available):
    n = limit['min_n'][0]
    check(n > 0 and n == limit['max_n'][0] and limit['robust'])
    c, e = limit['min_correct'][1], limit['min_retained'][2]
    lose = c - (4*n + 4)//5 + 1
    exclude = n//20 - e + 1
    check(min(lose, exclude) > 0)
    thresholds = dict(swap_loss=lose, swap_exclusion=exclude,
                      union_loss=lose, all_loss=lose)
    exact = {k: v if available[k] >= v else None for k, v in thresholds.items()}
    lower = min(lose, exclude)
    proven = [exact[k] for k in ('swap_loss','swap_exclusion') if exact[k] is not None]
    # When all assignments are fixed, a missing witness proves impossibility
    # for that criterion. The other one can still be breached later.
    attained = min(proven,default=None) if available['known'] == n else (
        lower if lower in proven else None)
    return dict(n=n, min_correct=c, max_excluded=e, known=dict(available),
                lower=thresholds, exact=exact, swap_lower=lower,
                swap_exact=attained)


def audit(folder):
    src = json.loads(h.SEAL.read_bytes())
    check(verify_or_write(h.SEAL,src,False) == s.LOCK and src['pins'] == h.pins())
    prior = json.loads(s.DEST.read_bytes())
    check(prior['seal'] == s.LOCK and prior['script'] == a.c.digest(HERE/'score232e.py'))
    counts = defaultdict(Counter)
    cells = {}
    for part in a.PARTS:
        for i,rec in enumerate(a.source(folder,part)):
            refs = list(b.prev.reference(rec))
            for mode in MODES:
                prefix = f'{part}/{mode}'
                rows = h.decode(src['records'].pop(f'{part}/{i}/{mode}'))
                for (lane,y,*_),row in zip(refs, rows, strict=True):
                    check(row.left and row.right)
                    if lane is not None:
                        counts[prefix,y].update(effect(row,lane,y))
        for mode in MODES:
            prefix = f'{part}/{mode}'
            meta = prior['counts'][prefix]
            check(meta['two'] == meta['n'] == a.N[part])
            check(sum(counts[prefix,y]['known'] for y in range(6))
                  == meta['n'] - meta['unresolved'])
            for y in range(6):
                q = f'q{y}'
                lim = prior['limits'][prefix+'/matched'][q]
                cells[prefix+'/'+q] = bound(lim,counts[prefix,y])
    check(not src['records'])
    return dict(seal=s.LOCK, scores=a.c.digest(s.DEST), script=a.c.digest(Path(__file__)),
                plan=a.c.digest(HERE/'PLAN232F.md'), cells=cells,
                observed_owner_at_use=False,timely=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,audit(Path(sys.argv[1])),len(sys.argv)==3))
