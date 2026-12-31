"""Audit 413B agreement under latent assignments and localize transition misses.

Post hoc diagnostics. No policy selection or relabelling of unresolved calls.
"""
from bisect import bisect_right
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture413b import c, ARMS, generate, seal_digest, require, verify_or_write
import bounds407 as limits


def evaluate(rows):
    results = {a: Counter() for a in ('total','r04','r05','r06')}
    counts = {mode:{arm:[Counter() for q in range(6)]
              for arm in ('fixed','agree')} for mode in ('full','loss')}
    for name,row,rec,out in rows:
        def transform(pair):
            aligned = [None]*len(limits.ARMS)
            for x,(a,b) in zip(pair,limits.INDICES,strict=True):
                aligned[a], aligned[b] = x[0][0], x[0][ARMS.index('agree')]
            return tuple(aligned)
        interval = limits.bounds(row, {i:(transform(pair),) for i,pair in out.items()})
        results['total'].update(interval)
        results[name].update(interval)
        truth = row['truth']
        times = [r['time_s'] for r in truth]
        events = c.ref.direct(row)
        links = c.ref.compatibility(events,row['clients'])
        first = {}
        for i in sorted(out,key=lambda j: events[j]['received_s']):
            who = links[i][0]
            if who!=c.ref.ACTORS[1]:
                continue
            t = events[i]['received_s']
            z = bisect_right(times,t)-1
            if z and t<times[z]+.25 and t<row['observation_end_s']:
                first.setdefault(z,i)
        for z, at in enumerate(times):
            if not z or at>=row['observation_end_s']:
                continue
            q = truth[z]['state']
            for k,mode in enumerate(counts):
                for arm, labels in counts[mode].items():
                    group = labels[q]
                    if z not in first:
                        group['outside'] += 1
                        continue
                    response = out[first[z]][k][0]
                    other, correct = response[ARMS.index(arm)]
                    if not correct:
                        group['wrong_lane'] += 1
                    elif correct != 1<<q:
                        group['mask_on_true_lane'] += 1
                    elif other:
                        group['lane_tie_only'] += 1
                    else:
                        group['strict'] += 1
    return dict(agreement_bounds=results,diagnosis=counts)


if __name__ == '__main__':
    rows = list(generate())
    pins, summary = rows.pop()
    seal = json.loads((HERE/'seal413b.json').read_bytes())
    require(seal['summary']==summary and seal['blocks']==len(pins)
            and seal['observations']==seal_digest(pins))
    out = evaluate(rows)
    base = json.loads((HERE/'results413b.json').read_bytes())
    for mode,arms in out['diagnosis'].items():
        for arm,groups in arms.items():
            for q,group in enumerate(groups):
                r = base['groups']['total'][mode]['actual_q'+str(q)][arm]
                require(sum(group.values())==r['n'] and group['strict']==r['strict']
                        and group['outside']==r['n']-r['window']
                        and group['wrong_lane']==r['wrong'])
    verify_or_write('diagnose413.json',out)
    print(out['diagnosis']['full']['agree'][4])
