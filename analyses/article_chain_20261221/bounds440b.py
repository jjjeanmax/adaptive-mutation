"""Post hoc ceilings for the observation alphabet of PLAN440B.

This reads a fixed design and aggregate counts. No fitting and no replay.
The optimum uses known labels to bound performance. Never use as forecasts.
"""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture440b import plan, require


def observations(cases, hide, depth, context):
    groups = defaultdict(Counter)
    for _,rep,_,pair in cases:
        for history,op,previous,q in pair:
            # At a given operation a visible status is a fixed function of
            # that operation and the preceding opens, independent of use.
            primary = child = False
            symbols = []
            for i,verb in enumerate(history):
                status = 404 if verb=='X' else 401 if verb=='C' and not primary else 200
                symbols.append((verb,None if hide and (rep+i)%32<4 else status))
                primary |= verb=='O'
                child |= verb=='J'
            key = (tuple(symbols[-depth:]),op,primary,child,previous if context else None)
            groups[key][q] += 1
    return groups


def largest(groups, counts):
    cap = tuple(n//20 for n in counts)
    initial = (0,)*len(cap)
    # Each state is the vector of used exclusion budgets. Retain the best
    # total and best q0 separately. They need not occur at the same policy.
    frontier = {initial:(0,0)}
    for rows in groups.values():
        # Any nonsingleton can be enlarged to all states without losing a hit.
        # A singleton not present in the group cannot improve either criterion.
        nxt = frontier.copy()
        for cost,(v,z) in frontier.items():
            for answer,hits in rows.items():
                spend = tuple(c+(0 if i==answer else rows[i]) for i,c in enumerate(cost))
                if any(c>b for c,b in zip(spend,cap)):
                    continue
                a,b = nxt.get(spend,(0,0))
                nxt[spend] = max(v+hits,a),max(z+hits*(answer==0),b)
        frontier = nxt
    return dict(cells=len(groups),exact=max(v for v,_ in frontier.values()),
                q0=max(z for _,z in frontier.values()))


def check():
    doc=json.loads((HERE/'results440b.json').read_bytes())
    cases=plan(False)
    counts=tuple(doc['groups'][f'q{i}']['full']['base']['n'] for i in range(6))
    require(counts==(240,48,48,48,48,48))
    need=tuple((4*n+4)//5 for n in counts)
    other=sum(need[1:])
    require(sum(need)==387)
    limits=doc['limits']['all']
    require(limits==dict(n=240,same=180,same_context=120))
    # Each remaining indistinguishable pair can supply a hit for q>0 only
    # by excluding the routine partner. This holds even with other signals
    # differentiating every pair from every other pair.
    split=other-(limits['n']-limits['same_context'])-counts[0]//20
    require(split==63)
    per_group=12
    split_in_blocks=sum(((h+per_group-1)//per_group)*per_group for h in need[1:])-120-counts[0]//20
    require(split_in_blocks==108)
    print('required',need,'necessary splits',split,split_in_blocks)
    for hide in (False,True):
        for depth in (3,0):
            for context in (False,True):
                groups=observations(cases,hide,depth,context)
                require(tuple(sum(c[i] for c in groups.values()) for i in range(6))==counts)
                if context and not hide:
                    for q in range(1,6):
                        require(sorted((v[0],v[q]) for k,v in groups.items()
                                       if k[1]=='-DOCHR'[q])==[(12,0),(12,36),(24,12)])
                best=largest(groups,counts)
                if context:
                    expected=(96,60) if not hide else (106,70) if depth else (116,80)
                    require((best['exact'],best['q0'])==expected)
                print('partial' if hide else 'full',depth or 'all',context,best)


if __name__=='__main__':
    check()
