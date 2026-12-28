"""Locate shortfalls without moving clocks, scoring late decisions or merging runs."""
from collections import Counter
import json
from pathlib import Path
import sys

import score269b as m
from score269b import check, HERE

DEST = HERE / 'audit269b.json'


def inspect(row, previous_limit, q):
    arrive, issue, read, use, end = (row[j] for j in (5, 8, 12, 13, 14))
    cut = min(*row[:4], row[7], previous_limit, m.prior.run.LIMIT)
    if row[-4] != 1 << q:
        return 'not_correct_singleton', None
    if max(arrive, issue) >= cut:
        stage = ('both_late' if min(arrive, issue) >= cut else
                 'work_late' if arrive >= cut else 'issue_late')
    elif not row[-1]:
        stage = 'not_seen'
    elif issue >= read:
        stage = 'order_unverified'
    elif read >= cut:
        stage = 'read_late'
    elif use >= cut:
        stage = 'use_late'
    elif end >= cut:
        stage = 'end_late'
    else:
        check(arrive < end and row[-2] == 1 << q)
        return 'timely', None
    # Positive gap to the strict inequality on a grid of integer ns.
    gap = end - cut + 1 if row[-1] and issue < read and row[-2] == 1 << q else None
    check(gap is None or gap > 0)
    return stage, gap


def cell(entries, previous, current):
    stages = Counter(x for x,_,_ in entries)
    n = len(entries)
    check(n == current['n'] == previous['n'])
    check(stages['timely'] == current['strict'])
    check(stages['not_correct_singleton'] + current['correct'] == n)
    ready = current['correct'] - sum(stages[k] for k in ('both_late','work_late','issue_late'))
    check(ready == current['both_before'])
    need = (4*n + 4)//5
    shortfall = max(0, need - stages['timely'])
    gaps = sorted(g for _,g,_ in entries if g is not None)
    # The paired comparison here uses each series' own strict limit.
    overlap = sum(x == 'timely' and before for x,_,before in entries)
    check(sum(v for _,_,v in entries) == previous['strict'])
    return dict(n=n, needed=need, missing=shortfall, ready=ready,
                minimum_missing_before_read=max(0,need-ready),
                stages=stages, both_timely=overlap,
                only_previous=previous['strict']-overlap,
                only_current=current['strict']-overlap,
                neither=n-current['strict']-previous['strict']+overlap,
                kth_observed_gap_ns=(gaps[shortfall-1] if 0 < shortfall <= len(gaps) else None))


def report(root):
    series = json.loads(m.DEST.read_bytes())['runs']
    before = json.loads(m.prior.DEST.read_bytes())['runs']
    current_stream = iter(m.batches())
    previous_stream = iter(m.prior.batches())
    cells = {}
    for i,rec in enumerate(m.a.ARCH.m.source(root)):
        refs = m.reference(rec)
        for mode in m.MODES:
            for size in m.trial.SIZES:
                ii,mm,ss,rows,old,limits = next(current_stream)
                j,bb,zz,prior,base,earlier = next(previous_stream)
                check((i,mode,size) == (ii,mm,ss) == (j,bb,zz) and old == prior)
                if {v[3] for v in refs} != set(range(6)):
                    continue
                key = f'{mode}/{size}'
                grouped = [[] for _ in range(6)]
                for v,r,b,x,p,z in zip(refs,rows,old,base,limits,earlier,strict=True):
                    q = v[3]
                    was = m.prior.evaluate(b,x,z,q)['strict']
                    grouped[q].append((*inspect(r,p,q),was))
                for q,entries in enumerate(grouped):
                    cells[f'{i}/{key}/q{q}'] = cell(entries,before[key][i][q],series[key][i][q])
    check(next(current_stream,None) is None and next(previous_stream,None) is None)
    check(len(cells)==96)
    return dict(cells=cells, seal=m.LOCK, earlier=m.prior.LOCK,
                program=m.a.c.digest(Path(__file__)), corporate=None, original_delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(m.t.verify_or_write(DEST,report(Path(sys.argv[1])),len(sys.argv)==3))
