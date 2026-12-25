"""Join the two locked passes to scenario intervals only here."""
from collections import Counter, defaultdict
from pathlib import Path
from random import Random
import sys
import capture152 as trial
import score147 as baseline
from score147 import p, ref, audit, s, compare, pairs, views, eligibility, summarize
from capture152 import check, digest, save, HERE

FORECAST = 'db2a7ea3c988950503a04c32a0fcad38707fe06145317c1028f700e054f6c351'
TIMES = '10305bfc898cbac2a75abdf59b6ee85a73c5372b58fcbd2e59df05cb554d684f'


def locked():
    for name,pin in [('sealed152',FORECAST),('times152',TIMES),('forecast147',trial.PRIOR)]:
        check(digest(HERE/(name+'.json'))==pin)
    d,t,old = map(p.read,('sealed152','times152','forecast147'))
    for data in (d,t):
        check(data['pins']==trial.pins() and data['prior']==trial.PRIOR and data['seed']==trial.SEED)
    check(old['pins']==trial.a.pins())
    return d['batches'],t['batches'],old['batches']


def evaluate(root):
    audit.provenance(root)
    d,t,old = locked()
    groups, runs, pair, timed, stats, timing, totals = (defaultdict(Counter) for _ in range(7))
    rng = Random(trial.SEED)
    summary = {}
    for i,run in enumerate(p.m.source(root)):
        refs,tags = ref.reference(run),audit.ordering(run)
        matched = list(ref.matching(refs,False))
        forecasts = {}
        for mode in trial.MODES:
            previous = {k:p.unpack(old[f'{v}/{mode}/{i}'][0]) for k,v in
                        [('base','off'), ('service','normal'), ('fault','wrong')]}
            base = previous['base']
            for option in (*previous,*trial.OPTIONS):
                name = f'{mode}/{option}'
                if option in previous:
                    masks = previous[option]
                else:
                    tape,counts = d.pop(f'{option}/{mode}/{i}')
                    stats[name].update(counts)
                    masks = p.unpack(tape)
                    if mode=='clean' or option in trial.UNCHANGED:
                        check(masks==base)
                if option in ('base','both'):
                    forecasts[mode,option] = masks
                pairs(pair,name,matched,masks)
                for x,tag,m,b in zip(refs,tags,masks,base,strict=True):
                    for view,q in views(x,tag):
                        for part in ('all',f'q{q}'):
                            c = groups[f'{name}/{view}/{part}']
                            s.count(c,m,q)
                            compare(c,b,m,q)
                        s.count(runs[f'{name}/{view}/{i}'],m,q)
        for mode in ('single','bursts'):
            base,new = (forecasts[mode,k] for k in ('base','both'))
            for n in (256,2048):
                name = f'{n}/{mode}'
                times = p.unpack(t.pop(f'{name}/{i}'))
                records = defaultdict(list)
                for x,tag,m,b,tm in zip(refs,tags,new,base,times,strict=True):
                    setup,first,left,right = tm
                    check(first==rng.randrange(2))
                    for k in (first,1-first):
                        check(tm[2+k][0]==rng.randrange(2))
                    checks = (eligibility(left),eligibility(right),eligibility(right,setup))
                    for key,v,mask,ok in zip(baseline.COSTS,(left,right,right),(b,m,m),checks,strict=True):
                        extra = setup if key=='charged' else 0
                        records[key].append(ok)
                        timing[f'{name}/{key}'].update(n=1,timeout=int(extra+v[6]>=s.LIMIT),
                                                       late=int(extra+v[6]>=v[7]))
                        for view,q in views(x,tag):
                            for part in ('all',f'q{q}'):
                                s.count(timed[f'{name}/{key}/{view}/{part}'],mask,q,ok)
                for key in baseline.COSTS:
                    pairs(totals,f'{name}/{key}',matched,base if key=='base' else new,records[key])
    check(i==11 and not d and not t)
    for c in (*groups.values(),*runs.values()):
        summarize(c,False)
    for c in timed.values():
        summarize(c,True)
    for mode in trial.MODES:
        for option in ('base','fault','service',*trial.OPTIONS):
            prefix = f'{mode}/{option}'
            check(pair[prefix+'/all']['n']==328)
            for view in ('primary','ordered'):
                c = groups[f'{prefix}/{view}/all']
                b = groups[f'{mode}/base/{view}/all']
                check(c['n']==b['n']==6088 and c['right']==b['right']+c['gained']-c['lost'])
                check(c['excluded']==b['excluded']+c['new_exclusions']-c['rescued'])
                if option=='both' and mode in ('single','bursts'):
                    better = groups[f'{prefix}/{view}/q3']['right'] > groups[f'{mode}/base/{view}/q3']['right']
                    summary[f'{mode}/{view}'] = dict(q3_increase=better,no_new_exclusions=not c['new_exclusions'])
        for option in trial.OPTIONS:
            if option!='wrong_both':
                check(not stats[f'{mode}/{option}']['false_recovery'])
    return dict(pins=[FORECAST,TIMES,trial.PRIOR],groups=groups,runs=runs,pairs=pair,
                timings=timing,timed=timed,timed_pairs=totals,stats=stats,criteria=summary)


if __name__ == '__main__':
    save('score152', evaluate(Path(sys.argv[1])),sys.argv[2:])
