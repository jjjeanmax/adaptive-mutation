"""Join waiting-time decisions to the client log, including mismatches."""
from collections import Counter, defaultdict
from hashlib import sha256
import sys

import capture155c as c
import score155b as baseline
import score155 as s
from score155 import (a, pack, check, read, save, digest, HERE, unpack, t, record, change)
from phase_line_size import describe
from phase_line_wait import WINDOW_NS

PIN = 'ae0e4f125b7dfac9dfc81ba925be39bf16433e64610091a896d3c7bda6034ac3'


def history_keys(h, cut, src):
    shape = describe(h,cut)
    check(shape is not None)
    bits = c.b.bits(src[:len(h)])
    age = (cut-h[0].received_ns)//WINDOW_NS if len(h)==1 else None
    return dict(both=(shape[4],bits), exact=(shape[2],bits),
                age=(shape[4],bits,age), signature=c.b.comparison(src[:len(h)]))


def limits(cells):
    # These are descriptive upper bounds for deterministic functions of the
    # logged keys only. The per-label bounds ignore joint feasibility.
    totals = sum(cells.values(),Counter())
    possible = Counter()
    for counts in cells.values():
        for q,n in counts.items():
            if all(other==q or 20*cost<=totals[other] for other,cost in counts.items()):
                possible[q] += n
    return dict(n=sum(totals.values()),keys=len(cells),totals=totals,
                singleton_budget_ceiling={k:possible[k] for k in totals},
                best_without_budget=sum(max(g.values()) for g in cells.values()),
                mixed=[dict(g) for k,g in sorted(cells.items()) if len(g)>1])


def summarize():
    check(digest(HERE/'sealed155c.json')==PIN and digest(HERE/'sealed155b.json')==baseline.PIN)
    result = read('sealed155c')
    old = read('sealed155b')
    check(result['pins']==c.pins() and tuple(result['methods'])==c.VIEWS and
          tuple(result['modes'])==c.MODES and tuple(result['setups'])==c.b.SETUPS)
    summary, paired, switches = (defaultdict(Counter) for _ in range(3))
    classes = defaultdict(lambda:defaultdict(Counter))
    single = defaultdict(Counter)
    for name in (*a.PILOTS,*a.SERIES):
        sample = 'pilot' if name in a.PILOTS else 'ci'
        part = result['series'][name]
        data = unpack(part['answers'])
        base = unpack(old['series'][name]['answers'])
        check(part['sha']==sha256(pack(data)).hexdigest() and
              part['events']==old['series'][name]['events'])
        records = (r for r in a.records(name) if name in a.PILOTS or r['spec']['block']>=20)
        for row, answers, earlier in zip(records,data,base,strict=True):
            groups,stop = a.streams(row)
            _,linked = s.qualify(row,groups)
            events = t.partition(row['decision_observation'])
            previous = {}
            cuts = a.windows(groups,stop)
            for i,(cut,batch,prior) in enumerate(zip(cuts,answers,earlier,strict=True)):
                roles = tuple(a.reference(row,k,cut) for k in groups)
                check(all(x[0][0]==y[2] for X,Y in zip(batch,prior,strict=True)
                          for x,y in zip(X,Y,strict=True)))
                times = ['first'] if not i else []
                if i==len(cuts)-1:
                    times.append('last')
                for k,q in zip(groups,roles,strict=True):
                    h = a.prefix(groups[k],cut)
                    for tag,key in history_keys(h,cut,events[k]).items():
                        for m in ['all',*times]:
                            classes[f'{sample}/{m}/{tag}'][key][f'q{q}']+=1
                    if len(h)==1:
                        for m in ['all',*times]:
                            age = (cut-h[0].received_ns)//WINDOW_NS
                            single[f'{sample}/{m}/q{q}'][f'{h[0].size}/{age}']+=1
                for setup,set_rows in zip(c.b.SETUPS,zip(*batch,strict=True),strict=True):
                    for mode,views in zip(c.MODES,zip(*set_rows,strict=True),strict=True):
                        for tag,col in zip(c.VIEWS,zip(*views,strict=True),strict=True):
                            head = f'{sample}/{setup}/{mode}/{tag}'
                            for slot,(q,mask) in enumerate(zip(roles,col,strict=True)):
                                if i:
                                    change(switches[head],previous[head,slot],(q,mask))
                                previous[head,slot]=(q,mask)
                                for m in times:
                                    key = f'{head}/{m}'
                                    record(summary[f'{key}/q{q}'],mask,q)
                                    record(summary[f'{key}/all'],mask,q)
                            if len(col)!=2:
                                continue
                            correct = all(mask==1<<q for q,mask in zip(roles,col,strict=True))
                            error = any(not mask&(1<<q) for q,mask in zip(roles,col,strict=True))
                            for m in times:
                                key = f'{head}/{m}'
                                paired[key].update(n=1,both=int(correct),excluded=int(error),
                                    unique=int(linked),unique_both=int(linked and correct))
    for values in summary.values():
        check(values['n']==values['right']+values['excluded']+values['ambiguous'])
        values['logical'] = (values['right']*5 >= values['n']*4 and
                             values['excluded']*20 <= values['n'])
    return dict(seal=PIN,baseline=baseline.PIN,groups=summary,pairs=paired,transitions=switches,
                single=single,bounds={k:limits(v) for k,v in classes.items()})


if __name__=='__main__':
    save('score155c',summarize(),sys.argv[1:])
