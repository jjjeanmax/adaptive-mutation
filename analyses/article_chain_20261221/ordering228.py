"""Passive joint-order sensitivity for the fixed 227E unique/common path."""
from collections import Counter, defaultdict
from itertools import product
from math import prod
from pathlib import Path
import json
import sys

import order_bounds147 as audit
import score227e as prior
from score227e import check, HERE

Q = range(6)
MODES = ('clean', 'both_bursts')
SIZES = (4096, 65536)
PINS = {
    'score227e.json': '674a7ae1bd2534483124ee8a9520ab4132e6b0cbb1808b639ca43a33f2296d20',
    'score227e.py': '8feb5ee57245fd3e9d00490e508820c73e782b5b389e260fb106246a7d7e5462',
    'score227d.py': '27a936ad08f8a75da5be0ce6ef68053cb05ef1be24b4c8a3f6a64f364c3cfe61',
    'order_bounds147.py': '8a12e301f39272a1d6740605b9b0ae28af7739313c37048fda8a9e23506f7c2c',
    'score138.py': '6f3048b7bb4d909a1ee19277005e8173aaf19e7a79cfd7c15705ed8e59e1ef5f',
    'reference_order146.py': '38773aae148254726f91f665133f8f35ad9798bb8aa54dd39525c9127349f98e',
    'score199.py': '9ca81e9d816f7544e2354fc25874d583d9bada618d1b47f7a725a83b3e0ee574',
    'score227.py': '9a0e9d114dbc61cc3170b23dc45a54e4fe10c604835ea445bc16c7c015ec2dcb',
}


def minimum_cover(needs, gains):
    """Minimum number of shared groups covering every positive deficit."""
    needs = tuple(needs)
    check(all(type(n) is int and n >= 0 for n in needs))
    kinds = Counter()
    for g in gains:
        check(len(g) == len(needs) and all(type(x) is int and x >= 0 for x in g))
        if any(g):
            kinds[tuple(g)] += 1
    # Keep one cost per unsatisfied vector. Saturate at zero and discard
    # states that cannot be covered even with all remaining groups.
    remaining = [sum(g[i]*n for g,n in kinds.items()) for i in range(len(needs))]
    states = {needs: 0}
    for g,n in sorted(kinds.items(), reverse=True):
        remaining = [r-n*x for r,x in zip(remaining,g,strict=True)]
        new = {}
        for residual,cost in states.items():
            for used in range(n+1):
                rest = tuple(max(0,y-used*x) for y,x in zip(residual,g,strict=True))
                if all(y<=r for y,r in zip(rest,remaining,strict=True)):
                    if rest not in new or cost+used < new[rest]:
                        new[rest] = cost+used
                if not any(rest):
                    break
        states = new
    return states.get((0,)*len(needs))


def constraints(base, blocks):
    """Worst margins over clock cuts, and gains if the return condition holds.

    Each block is (first allowed cut, contributions at ALL cuts in order).
    A block gets one cut common to all metrics. For a universal guarantee
    coordinatewise minima suffice even if their witnesses differ.
    """
    lower, upper = list(base), list(base)
    gains = []
    for first, choices in blocks:
        check(0 <= first < len(choices))
        check(all(len(x)==len(base) for x in choices))
        gain = []
        for j,values in enumerate(zip(*choices, strict=True)):
            low = min(values)
            lower[j] += low
            upper[j] += max(values)
            gain.append(min(values[first:])-low)
        gains.append(tuple(gain))
    return lower, upper, gains


def coverage(bounds):
    # A single choice of certified groups must cover every condition.
    needs, rows = [], []
    for name,(low,_,gains) in bounds.items():
        check(len(gains)==len(next(iter(bounds.values()))[2]))
        for j,margin in enumerate(low):
            if margin < 0:
                needs.append([name, j//2, ('right','exclusion')[j%2], -margin])
                rows.append([g[j] for g in gains])
    vectors = list(zip(*rows,strict=True)) if rows else []
    count = minimum_cover([x[-1] for x in needs], vectors)
    return dict(constrained=needs, minimum=count,
                gains=[[list(g),n] for g,n in sorted(Counter(vectors).items())])


def valid_counts(line):
    n,right,excluded = line
    check(n>0 and 0<=right and 0<=excluded and right+excluded<=n)
    return 5*right >= 4*n and 20*excluded <= n


def margins(rows):
    return tuple(x for n,r,e in rows for x in (5*r-4*n,n-20*e))


def contribution(indices, cut, labels, forecasts):
    table = [[0,0,0] for _ in Q]
    for j,k in enumerate(indices):
        q = labels[k][int(j<cut)]  # old prefix, new suffix
        mask,on_time = forecasts[k]
        check(q in Q and type(mask) is int and 0<mask<64 and type(on_time) is bool)
        row = table[q]
        row[0] += 1
        row[1] += int(on_time and mask == 1<<q)
        row[2] += int(not mask & (1<<q))
    return table


def summarize(tables):
    def extremes(values):
        return [min(values),max(values)]

    passed = Counter()
    for table in tables:
        check(sum(x[0] for x in table)==6088)
        passed[tuple(q for q in Q if not valid_counts(table[q]))] += 1
    return dict(failures=[[list(k),v] for k,v in sorted(passed.items())],
                per_phase=[[extremes([row[q][i] for row in tables]) for i in range(3)] for q in Q],
                all=[extremes([sum(x[i] for x in row) for row in tables]) for i in range(3)])


def orders(labels, groups, forecasts, reference, patterns):
    fixed = [i for i,(new,old) in enumerate(labels) if new==old]
    base = contribution(fixed,0,labels,forecasts)
    blocks, variants = [], []
    for indices,first,actual in groups:
        table = [contribution(indices,k,labels,forecasts) for k in range(len(indices)+1)]
        blocks.append((first,[margins(x) for x in table]))
        variants.append(table)
    limits = constraints(margins(base),blocks)
    # Minimum N in every phase is positive even on fixed rows alone.
    check(all(row[0]>0 for row in base))

    def combine(cuts):
        table = [x.copy() for x in base]
        for k,options in zip(cuts,variants,strict=True):
            for q,(n,r,e) in enumerate(options[k]):
                if n:
                    row = table[q]
                    row[0] += n
                    row[1] += r
                    row[2] += e
        return table

    for prefix,cuts in (('',[0]*len(groups)), ('ordered_',[v[2] for v in groups])):
        for q,row in enumerate(combine(cuts)):
            ref = reference[prefix+f'q{q}']
            check(row==[ref['n'],ref['common'],ref['excluded']])
    data = [combine(cuts) for cuts in patterns]
    low,high,approx = limits
    by_margin = []
    for j,values in enumerate(zip(*(margins(rows) for rows in data),strict=True)):
        check(min(values)==low[j]+sum(x[j] for x in approx))
        check(max(values)<=high[j])
        by_margin.append([min(values),max(values)])
    summary = summarize(data)
    summary.update(clock_margins=[[x,y] for x,y in zip(low,high,strict=True)],
                   returns_margins=by_margin)
    return summary,limits,[all(map(valid_counts,x)) for x in data]


def get_groups(root):
    labels, groups = [], []
    counters = Counter()
    for rec in prior.prior.f.m.source(root):
        refs = prior.t.prior.reference(rec)
        tags = audit.audit.ordering(rec)
        backs = audit.common(rec, refs, counters)
        pairs,first = prior.t.prior.groups(refs)
        check(all(not refs[l][5] and not refs[h][5] for _,l,h,_ in pairs))
        check(all(not refs[j][5] for j in first))
        counters['pairs'] += len(pairs)
        counters['first'] += len(first)
        local = defaultdict(list)
        for ref,tag in zip(refs,tags,strict=True):
            at,due,actor,new,old,edge = ref[:6]
            if new!=old:
                check(actor=='agent' and edge and at==due==ref[-1])
                local[at].append((len(labels),tag))
            else:
                check(tag=='apart')
            labels.append((new,old))
        for at,entries in local.items():
            n,r = len(entries),len(backs[at])
            check(1<=n<=r<=2 and n==backs[at].count(at))
            ids,tied = zip(*entries,strict=True)
            check(len({labels[i] for i in ids})==1)
            position = tied.count('before')
            check(tied==('before',)*position+('after',)*(n-position))
            check(position>=1+n-r)
            groups.append((ids,1+n-r,position))
    check(counters['pairs']==524 and counters['first']==93 and counters['slack']==400)
    check(counters['changes']==108 and counters['return_only']==10)
    check(len(labels)==6088 and len(groups)==98 and sum(len(g[0]) for g in groups)==105)
    return labels,groups,counters


def read_forecasts(records,mode,r,size):
    rows = []
    for i in range(12):
        pre = f'{i}/{mode}/{r}/{size}/'
        active,ctrl = (records[pre+arm][0] for arm in ('unique','control'))
        for group,control in zip(active,ctrl,strict=True):
            check(group[0]==control[0] and group[1]==group[2])
            early = prior.prior.timing(group[3],control[3])[1]
            rows.extend((mask[0],early) for mask in group[1])
    check(len(rows)==6088)
    return rows


def run(root):
    for name,pin in PINS.items():
        check(prior.a.c.digest(HERE/name)==pin)
    check(prior.t.frozen.CUTS[0]=='common' and prior.prior.LIMIT==250000000)
    # Includes all provenance, masks, group order, control and clock checks.
    old = prior.score(root)
    check(old==json.loads((HERE/'score227e.json').read_bytes()))
    records = prior.load()['records']
    labels,groups,counters = get_groups(root)
    patterns = list(product(*(range(k,len(ids)+1) for ids,k,_ in groups)))
    check(len(patterns)==1024)
    check(tuple(k for _,_,k in groups) in patterns)
    clock_count = prod(len(ids)+1 for ids,_,_ in groups)
    check(clock_count==2**91*3**7)
    stats, bounds, passed = {}, {}, {}
    for mode in MODES:
        baseline = None
        for r,size in product(range(2), SIZES):
            name = f'{mode}/{r}/{size}'
            ref = old['stats'][name+'/unique/common']
            outputs = read_forecasts(records,mode,r,size)
            masks = [x[0] for x in outputs]
            if baseline is None:
                baseline = masks
            check(masks==baseline)
            stats[name],bounds[name],passed[name] = orders(labels,groups,outputs,ref,patterns)
    joint = {}
    for size in SIZES:
        for mode in (*MODES,'both'):
            names = [name for name in stats if name.endswith('/'+str(size))
                     and (mode=='both' or name.startswith(mode+'/'))]
            joint[f'{mode}/{size}'] = dict(
                passing=sum(all(passed[name][j] for name in names) for j in range(len(patterns))),
                **coverage({k:bounds[k] for k in names}))
    return dict(pins=PINS,script=prior.a.c.digest(Path(__file__)),trace=prior.LOCK,
                path='unique/common',corporate=None,original_delivery=None,
                counters=counters,conditional_orders=len(patterns),clock_orders=str(clock_count),
                groups=len(groups),n=len(labels),stats=stats,joint=joint)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = run(Path(sys.argv[1]))
    print(prior.c.verify_or_write(HERE/'ordering228.json',result,len(sys.argv)==3))
