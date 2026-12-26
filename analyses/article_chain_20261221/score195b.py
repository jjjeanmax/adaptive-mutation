"""Audit missing links, pause expiry and two-per-side support after sealing."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import sys

import predict195b as p
from predict195b import NAMES, MODES, HERE, c, check, digest, save
import score195 as old

SEAL = '760e77a5f72ff598a8e263eb8dd6d3cb1747dfa8af231e72d50fb898addb7a57'
SCORED = 'f7ff433f02bf8732cc99cec9bb1a4b857f57265c6de4a157208db749b24527f4'


def count(timeline, answers, groups):
    # Reuse the same four-column match function including tie/duplicate semantics.
    # Run the fifth column through the first position for an identical test.
    first = [x._replace(signals=x.signals[:4]) for x in answers]
    extra = [x._replace(signals=x.signals[4:]) for x in answers]
    _,result = old.signal_counts(timeline, first, groups)
    _,last = old.signal_counts(timeline, extra, groups)
    return dict(result,spaced=last[old.RULES[0]])


def crossing(groups, answers, missing):
    # Gaps from the retrospective assignment check do not identify their owner.
    total = Counter()
    for tick,batch in groups:
        seen = set()
        for i,item,_ in batch:
            for rule,x in zip(NAMES,answers[i].signals,strict=True):
                key = item.query.before,rule,x
                if x and x.fresh and key not in seen:
                    seen.add(key)
                    if bisect_right(missing,x.start)<bisect_right(missing,tick):
                        total[rule]+=1
    return total


def better(a,b):
    return a['registered']>b['registered'] and a['invalid']<=b['invalid']


def tally_run(work):
    return [v[t] for v in work.values() for t in ('registered','invalid')]


def report(folder, root):
    check(digest(HERE/'sealed195b.json')==SEAL and digest(HERE/'score195.json')==SCORED)
    doc = c.read('sealed195b')
    check(doc['pins']==p.pins() and tuple(doc['names'])==NAMES and tuple(doc['modes'])==MODES)
    prior = c.read('score195')
    check(prior['seal']==old.SEAL)
    old.order.provenance(root)
    totals = defaultdict(lambda:defaultdict(lambda:defaultdict(Counter)))
    breaks = defaultdict(lambda:defaultdict(Counter))
    runs = defaultdict(lambda:defaultdict(list))
    last = None
    for part,i,mode,name,groups,values,rec,missing in p.runs(folder,root):
        key = f'{part}/{mode}/{name}'
        forecasts = {}
        for variant,seal in zip(MODES,doc['records'].pop(f'{key}/{i}'),strict=True):
            if variant=='broken' and not missing:
                out = forecasts['pause']
            else:
                out = p.replay(groups,values,missing,variant)
            check(p.base.seal(groups,out)==seal)
            forecasts[variant]=out
        if last!=(part,i):
            source,_,unbound = old.facts(rec,part)
            check(len(missing)==unbound)
            last = (part,i)
            views = {'primary':old.Timeline(rec,source,groups,False)}
            if part=='r08b':
                views['ordered'] = old.Timeline(rec,source,groups,True)
        for variant,answers in forecasts.items():
            overlap = crossing(groups,answers,missing)
            if variant=='broken':
                check(not overlap)
            breaks[key][variant].update(overlap)
            for view,timeline in views.items():
                k = key+'/'+view
                result = count(timeline,answers,groups)
                for rule,stats in result.items():
                    totals[k][variant][rule].update(stats)
                runs[k][variant].append(tally_run(result))
    check(not doc['records'] and totals.keys()==prior['alerts'].keys())
    tests = {}
    for key,work in totals.items():
        check({k:dict(work['continuous'][k]) for k in old.RULES}==prior['alerts'][key])
        if key.startswith('r08b/'):
            check(work['pause']==work['broken'])
        now = work['broken']
        tests[key] = dict(spaced_over_twice=better(now['spaced'],now['twice']),
                          spaced_over_old=better(now['spaced'],work['continuous']['tolerant']),
                          tolerant_over_twice=better(now['tolerant'],now['twice']))
    return dict(seal=SEAL,base=SCORED,alerts=totals,uncertain_link=breaks,
                runs=runs,run_fields=[k+'_'+s for k in NAMES for s in ('registered','invalid')],
                criteria=tests, timing=None, corporate_validation=None)


if __name__ == '__main__':
    save('score195b', report(*map(Path,sys.argv[1:3])), sys.argv[3:])
