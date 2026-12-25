"""Post-hoc sharp per-phase sensitivity for the 168 unresolved r04 roles.

No new estimator input. Keep the union for every unresolved role. Enumerate
only jointly feasible histories within each complete block of pending calls.
The endpoints of different metrics need not describe the same assignment.
"""
from bisect import bisect_right
from collections import Counter
from fractions import Fraction
from pathlib import Path
import sys

import score153 as score
from capture153 import a, p, HERE, check, digest, read, save


def blocks(record):
    events = a.ref.direct(record)
    series = [(e['received_s'],i,None) for i,e in events.items()]
    series.extend((c['time_s'],None,c) for c in record['clients'])
    series.sort(key=lambda row:row[0])
    check(all(u[0]<v[0] for u,v in zip(series,series[1:])))
    states = {(None,None,())}
    ids = []
    for _, idx, client in series:
        updated = set()
        for left, right, path in states:
            if idx is not None:
                if left is None:
                    updated.add((idx,right,path+(0,)))
                if right is None:
                    updated.add((left,idx,path+(1,)))
            else:
                role = a.ref.ACTORS.index(client['actor'])
                current = (left,right)[role]
                if current is not None and events[current]['status']==client['status']:
                    updated.add((None if role==0 else left,None if role==1 else right,path))
        check(bool(updated))
        states = updated
        if idx is not None:
            ids.append(idx)
        if all(l is None and r is None for l,r,_ in states):
            paths = [path for _,_,path in states]
            check(all(len(path)==len(ids) for path in paths))
            yield ids,paths
            ids,states = [],{(None,None,())}
    check(not ids)


def extend(counts, options):
    return {(n+i, r+j, e+k) for n,r,e in counts for i,j,k in options}


def bounds(values):
    out = {}
    for key,index in [('right',1),('excluded',2)]:
        check(all(n>0 and 0<=r<=n-e<=n for n,r,e in values))
        order = sorted(values,key=lambda row:(Fraction(row[index],row[0]),row))
        out[key] = [[row[index],row[0]] for row in (order[0],order[-1])]
    out['n'] = [min(v[0] for v in values),max(v[0] for v in values)]
    out['always_pass'] = all(5*r>=4*n and 20*e<=n for n,r,e in values)
    return out


def evaluate(root):
    check(digest(HERE/'sealed153.json')==score.PIN)
    check(digest(HERE/'score153.json')=='7352b6833b14069e2de4f4fa10077b80f66925d9df0d007b196ad05d4a5d74a7')
    forecasts, base = read('sealed153'),read('score153')
    targets = [[(mode,q),{tuple(base['groups'][f'r04/{mode}/key/q{q}'][k]
                                for k in ('n','right','excluded'))}]
               for mode in a.MODES for q in range(6)]
    counts = dict(targets)
    histogram = Counter()
    unresolved = 0
    for i,rec in enumerate(a.archive(root)):
        times = [r['time_s'] for r in rec['truth']]
        unknown = {idx:(pos,rec['truth'][bisect_right(times,t)-1]['state'])
                   for pos,((t,idx,_),ref) in enumerate(zip(a.direct(rec),score.labels(rec),strict=True))
                   if ref is None}
        unresolved += len(unknown)
        seals = {mode:p.unpack(forecasts['cases'][f'r04/{mode}/{i}']['masks']) for mode in a.MODES}
        for ids, paths in blocks(rec):
            missing = [(k,unknown.pop(idx)) for k,idx in enumerate(ids) if idx in unknown]
            if not missing:
                continue
            histogram[len(missing)] += 1
            for k,_ in missing:
                check({path[k] for path in paths}=={0,1})
            for (mode,phase), seen in counts.items():
                additions = set()
                for path in paths:
                    masks = [seals[mode][pos][0] | seals[mode][pos][1]
                             for k,(pos,q) in missing if (q if path[k] else 0)==phase]
                    additions.add((len(masks),sum(m==1<<phase for m in masks),
                                   sum(not m & (1<<phase) for m in masks)))
                counts[mode,phase] = extend(seen,additions)
        check(not unknown)
    check(unresolved==168)
    return dict(blocks={str(k):v for k,v in histogram.items()},unresolved=unresolved,
                per_phase={f'{m}/q{q}':bounds(values) for (m,q),values in counts.items()})


if __name__ == '__main__':
    save('bounds153',evaluate(Path(sys.argv[1])),sys.argv[2:])
