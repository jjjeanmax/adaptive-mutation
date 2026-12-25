"""Join the two frozen artifacts with the reference. Never run the estimator."""
from collections import Counter, defaultdict
from pathlib import Path
from random import Random
import sys
import capture147 as a
import scored146 as s
import order_bounds147 as o
from scored146 import audit, p, read, save, digest, check, HERE, ref, clock_summary

FORECAST = '77d4bd0998b661a16f4bdad9569b09dcd805cd11676e1d0e41a09feba39a11b2'
TIMES = 'c68378d69acbb0acb10a133e377502887db270e7725cf3ca946de2453c4ca7d9'
COSTS = ('base','normal','charged')


def eligibility(t, setup=0):
    before, strict = s.flags(t)
    check(type(setup) is int and setup>=0)
    end = t[6]+setup
    return (before and end<min(s.LIMIT,t[7]),
            strict and end<min(s.LIMIT,t[7]) and t[2]+end<t[1])


def compare(c, b, m, q):
    target = 1<<q
    c['changed'] += int(b!=m)
    c['gained'] += int(b!=target and m==target)
    c['lost'] += int(b==target and m!=target)
    c['rescued'] += int(not b&target and bool(m&target))
    c['new_exclusions'] += int(bool(b&target) and not m&target)


def pairs(table, name, matched, masks, timed=None):
    for q,l,r in matched:
        ok = masks[l]==1 and masks[r]==1<<q
        for part in ('all',f'q{q}'):
            c = table[f'{name}/{part}']
            c['n'] += 1
            c['right'] += int(ok)
            c['excluded'] += int(not masks[l]&1 or not masks[r]&(1<<q))
            if timed is not None:
                c['strict'] += int(ok and timed[l][1] and timed[r][1])


def views(x, tag):
    return ('primary',x[3]),('ordered',x[4] if tag=='before' else x[3])


def summarize(c, timed):
    check(c['n']>0 and c['n']==c['right']+c['ambiguous']+c['incorrect_single'])
    c['logical'] = o.passed((c['n'],c['right'],c['excluded']))
    if timed:
        check(c['strict']<=c['before_end']<=c['right'])
        c['passed'] = o.passed((c['n'],c['strict'],c['excluded']))
    else:
        for key in ('before_end','strict','before_end_eligible','strict_eligible'):
            del c[key]


def score(root):
    audit.provenance(root)
    for name,pin in [('forecast147',FORECAST),('times147',TIMES),('times146',a.PREVIOUS),
                     ('reference_order146',o.ORDER)]:
        check(digest(HERE/(name+'.json'))==pin)
    d, t = read('forecast147'), read('times147')
    for data in (d,t):
        check(data['pins']==a.pins() and data['prior']==s.PIN and data['seed']==a.SEED)
    prev = read('times146')['batches']
    groups, runs, pair, timed, stats, timing, totals = (defaultdict(Counter) for _ in range(7))
    spans = defaultdict(lambda:defaultdict(list))
    fixed, tied = defaultdict(list), defaultdict(list)
    rng = Random(a.SEED)
    for i,run in enumerate(p.m.source(root)):
        refs, tags = ref.reference(run), audit.ordering(run)
        returns = o.common(run,refs,Counter())
        matched = list(ref.matching(refs,False))
        forecasts = {}
        for mode in a.MODES:
            base = [x[0] for x in p.unpack(prev[f'256/{mode}/{i}'][0])]
            for option in ('base',*a.OPTIONS):
                name = f'{mode}/{option}'
                if option=='base':
                    masks = base
                else:
                    tape,counts = d['batches'].pop(f'{option}/{mode}/{i}')
                    stats[name].update(counts)
                    masks = p.unpack(tape)
                    if mode=='clean' or option in ('foreign','off'):
                        check(masks==base)
                if option in ('base','normal'):
                    forecasts[mode,option] = masks
                pairs(pair,name,matched,masks)
                tied_run = defaultdict(list)
                for x,tag,m,b in zip(refs,tags,masks,base,strict=True):
                    for view,q in views(x,tag):
                        for part in ('all',f'q{q}'):
                            c = groups[f'{name}/{view}/{part}']
                            s.count(c,m,q)
                            compare(c,b,m,q)
                        s.count(runs[f'{name}/{view}/{i}'],m,q)
                    if option=='normal':
                        if tag=='apart':
                            fixed[mode].append((x[3],m))
                        else:
                            tied_run[x[0]].append((x[4],x[3],m))
                for stamp,rows in tied_run.items():
                    check(len(rows)==returns[stamp].count(stamp))
                    tied[mode].append((rows,len(returns[stamp])))
        for mode in ('single','bursts'):
            base, new = (forecasts[mode,k] for k in ('base','normal'))
            for n in (256,2048):
                name = f'{n}/{mode}'
                times = p.unpack(t['batches'].pop(f'{name}/{i}'))
                records = defaultdict(list)
                for x,tag,m,b,tm in zip(refs,tags,new,base,times,strict=True):
                    setup,first,left,right = tm
                    check(first==rng.randrange(2))
                    for k in (first,1-first):
                        check(tm[2+k][0]==rng.randrange(2))
                    checks = (eligibility(left),eligibility(right),eligibility(right,setup))
                    spans[name]['advance'].append(setup)
                    for key,v,mask,ok in zip(COSTS,(left,right,right),(b,m,m),checks,strict=True):
                        records[key].append(ok)
                        extra = setup if key=='charged' else 0
                        spans[name][key+'_including_pre'].append(v[2]+v[6]+extra)
                        row = timing[f'{name}/{key}']
                        row['n'] += 1
                        row['timeout'] += int(extra+v[6]>=s.LIMIT)
                        row['late'] += int(extra+v[6]>=v[7])
                        for view,q in views(x,tag):
                            for part in ('all',f'q{q}'):
                                s.count(timed[f'{name}/{key}/{view}/{part}'],mask,q,ok)
                for key in COSTS:
                    pairs(totals,f'{name}/{key}',matched,base if key=='base' else new,records[key])
    check(i==11 and not d['batches'] and not t['batches'])
    for c in (*groups.values(),*runs.values()):
        summarize(c,False)
    for c in timed.values():
        summarize(c,True)
    bound = {}
    for mode in a.MODES:
        check(len(fixed[mode])==5983 and len(tied[mode])==98)
        for option in ('base',*a.OPTIONS):
            check(pair[f'{mode}/{option}/all']['n']==328)
            for view in ('primary','ordered'):
                for part in ('all',*(f'q{q}' for q in o.Q)):
                    c = groups[f'{mode}/{option}/{view}/{part}']
                    b = groups[f'{mode}/base/{view}/{part}']
                    check(c['n']==b['n'] and c['right']==b['right']+c['gained']-c['lost'])
                    check(c['excluded']==b['excluded']+c['new_exclusions']-c['rescued'])
        for q in o.Q:
            bound[f'{mode}/q{q}'] = o.bounds(o.attainable(fixed[mode],tied[mode],q))
    check(all(c['n']==6088 for c in timing.values()) and len(timing)==12)
    return dict(forecast=FORECAST,trace=TIMES,versions=t['versions'],groups=groups,
                runs=runs,pairs=pair,timed=timed,timed_pairs=totals,stats=stats,
                order=bound,timing=timing,
                ns={k:{v:clock_summary(ts) for v,ts in g.items()} for k,g in spans.items()})


if __name__=='__main__':
    save('score147',score(Path(sys.argv[1])),sys.argv[2:])
