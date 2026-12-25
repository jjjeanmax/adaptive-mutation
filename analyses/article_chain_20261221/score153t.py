"""Evaluate the frozen timing capture against the two processes' events on one local clock."""
from collections import Counter, defaultdict
from pathlib import Path
from random import Random
from statistics import median
import sys

import score147 as old
import timed153 as timed
from score138 import matching, reference
from timed153 import check, digest, read, save, HERE, p

TIME = '53d1d49fca1c02ca525ff464df46ec177ba7753649c8e2e4ea0a9339e8d77308'
RESULT = '7352b6833b14069e2de4f4fa10077b80f66925d9df0d007b196ad05d4a5d74a7'


def methods(costs, direct, ready):
    check(len(costs)==2 and all(type(x) is int and x>=0 for x in costs))
    for name, row, extra in [('direct',direct,0), ('ready',ready,0),
                             ('direct_full',direct,costs[0]), ('ready_full',ready,costs[1])]:
        yield name, row, extra, old.eligibility(row, extra)


def measure(root):
    p.provenance(root)
    for name, code in [('times153',TIME), ('sealed153',timed.PIN), ('score153',RESULT)]:
        check(digest(HERE/(name+'.json')) == code)
    records, seal, previous = map(read, ['times153','sealed153','score153'])
    check(records['pins']==timed.pins() and records['seed']==timed.SEED)
    check(records['forecasts']==timed.PIN and seal['pins']==timed.t.pins())
    rng = Random(timed.SEED)
    groups, runs, pairs, delta = (defaultdict(Counter) for _ in range(4))
    times = defaultdict(lambda:defaultdict(list))
    for i, record in enumerate(p.m.source(root)):
        refs = reference(record)
        matches = list(matching(refs,False))
        lanes = 'two' if len({r[2] for r in refs})==2 else 'one'
        for n, mode in timed.CELLS:
            name = f'{n}/{mode}/'
            head = name+lanes+'/'
            tape = p.unpack(records['batches'].pop(name+str(i)))
            truth = seal['cases'][f'r08b/{mode}/{i}']
            rows = p.unpack(truth['masks'])
            check(timed.a.sealed(rows)==truth)
            masks = [(x,y)[j] if j is not None else 63 for x,y,j in rows]
            outcomes = defaultdict(list)
            for ref, m, (first, costs, l, r) in zip(refs,masks,tape,strict=True):
                check(first == rng.randrange(2))
                for k in (first, 1-first):
                    check((l,r)[k][0] == rng.randrange(2))
                q = ref[3]
                for tag, row, setup, ok in methods(costs,l,r):
                    key = head+tag
                    outcomes[key].append(ok)
                    for suffix in ('all',f'q{q}'):
                        old.s.count(groups[key+'/'+suffix],m,q,ok)
                    old.s.count(runs[key+'/'+str(i)],m,q,ok)
                    times[key]['receive'].append(row[6]+setup)
                    times[key]['setup'].append(setup)
                    times[key]['raw'].append(row[1])
                a,b = (outcomes[head+k][-1][1] and m == 1 << q for k in ('direct','ready'))
                delta[head[:-1]].update(n=1, gained=int(b and not a), lost=int(a and not b))
            for key, flags in outcomes.items():
                old.pairs(pairs,key,matches,masks,flags)
    check(i==11 and not records['batches'])
    for c in groups.values():
        old.summarize(c, True)
    summary = {}
    for key, sets in times.items():
        n,mode,g,tag = key.split('/')
        c = groups[key+'/all']
        prev = previous['groups'][f'{g}/{mode}/key/all']
        check(all(c[k]==prev[k] for k in ('right','n','excluded','ambiguous')))
        summary[key] = {k:median(v) for k,v in sets.items()}
        summary[key]['timeouts'] = sum(t>=old.s.LIMIT for t in sets['receive'])
        if g=='two':
            check(pairs[key+'/all']['n']==328)
    for head,c in delta.items():
        before,after = (groups[head+'/'+k+'/all']['strict'] for k in ('direct','ready'))
        check(before+c['gained']-c['lost']==after)
        c['improvement'] = after > before and all(groups[f'{head}/ready/q{i}']['strict'] >=
              groups[f'{head}/direct/q{i}']['strict'] for i in range(6)
              if f'{head}/direct/q{i}' in groups)
    return dict(pins=[TIME, timed.PIN, RESULT], groups=groups, runs=runs, pairs=pairs,
                delta=delta, median_ns=summary, corporate_validation=None)


if __name__ == '__main__':
    save('score153t', measure(Path(sys.argv[1])), sys.argv[2:])
