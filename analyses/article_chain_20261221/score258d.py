"""Audit numerical responses by perturbation after the 258D capture was sealed."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import live258d as live
from live258d import job,a,HERE,check,MAX_AGE,verify_or_write
from score258c import describe, oracle

LOCK = 'ad6478d827bd94948829534b749b74b51faca0765179309e9e57056c141b8ff4'
DEST = HERE/'score258d.json'


def observed(steps,source,groups):
    return oracle(lambda x:live.evaluate(steps,x),source,groups)


def grade():
    check(a.c.digest(live.DEST)==LOCK)
    saved = json.loads(live.DEST.read_bytes())
    check(saved['pins']==live.pins() and tuple(saved['faults'])==live.FAULTS)
    trace = iter(live.unpack(saved))
    metrics = defaultdict(Counter)
    intervals = defaultdict(list)
    durations = Counter()
    for key,prior,groups,source,order,variants in job.cases():
        pairs = defaultdict(dict)
        answers = {}
        for variant in variants:
            recipe = live.build(groups,order,variant)
            check(len(recipe)==13)
            answers[variant] = observed(recipe,source,groups)
            check(answers[variant]==oracle(job.prepare(order,variant),source,groups))
        for variant in variants:
            times,controls,value,mask,forecasts = next(trace)
            check(prior==mask and tuple(sorted(times))==times)
            base,truth = answers[variant]
            check(base==value==sum(source))
            available,cut,issued,accepted,applied,end = times
            strict = available<cut<issued<accepted<applied<MAX_AGE
            cost = accepted-available
            early = [cost<t for t in controls]
            durations.update(n=1,strict=int(strict),tied_use=int(accepted==applied),
                             tied_receipt=int(issued==accepted),tied_cut=int(available==cut),
                             earlier_than_first=int(early[0]),earlier_than_second=int(early[1]),
                             earlier_than_both=int(all(early)),
                             strict_and_earlier_than_both=int(strict and all(early)),
                             before_both_from_start=int(accepted<min(controls)),
                             before_250ms=int(accepted<MAX_AGE))
            for field,t in zip(('available','cut','issued','accepted','application','end',
                                'plain_before','plain_after'),times+controls,strict=True):
                intervals[field].append(t)
            intervals['available_to_accept'].append(cost)
            intervals['accepted_to_use'].append(applied-accepted)
            intervals['cut_to_issue'].append(issued-cut)
            group = {(1,1):'sum',(-1,1):'other_sum',(-1,-1):'within_group'}[truth]
            declared = (1,1,mask|1,base)
            protection = (*forecasts[0][:2],mask|1,base)
            for name,(order_ok,owner_ok,updated,output) in zip(
                    ('measured',)+live.FAULTS+('declared_sum','retain_routine'),
                    forecasts+(declared,protection),strict=True):
                expected,reference = answers[(variant+1)%3] if name=='change' else answers[variant]
                check(output==expected and updated&mask==mask)
                unknown = order_ok==0 or owner_ok==0
                correct = (order_ok,owner_ok)==reference
                pairs[name][group] = correct
                cell = metrics[name+'/'+group]
                cell.update(n=1,correct=int(correct),unknown=int(unknown),
                    wrong=int(not unknown and not correct),
                    prior_excludes_routine=int(not mask&1),
                    excludes_routine=int(not updated&1),
                    single_routine=int(updated==1),changed=int(updated!=mask),
                    lost_single_routine=int(mask==1 and updated!=1))
                if name=='measured':
                    cell.update(timely_correct=int(correct and strict),
                                ahead_of_controls=int(correct and strict and all(early)))
        for arm,points in pairs.items():
            check(len(points)==3)
            for case in ('other_sum','within_group'):
                metrics[arm+'/pairs/'+case].update(n=1,correct=int(points['sum'] and points[case]))
    check(next(trace,None) is None and durations['n']==14532)
    for arm in pairs:
        for case in points:
            check(metrics[arm+'/'+case]['n']==4844)
    check(metrics['measured/sum']['prior_excludes_routine']==2852)
    return dict(metrics=metrics,intervals_ns={k:describe(v) for k,v in intervals.items()},
                durations=durations,seal=LOCK,script=a.c.digest(Path(__file__)),
                corporate=None,archive_delivery=None,incident_truth=None,
                within_group_differences=30*14532,unit_increments=12*14532)


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(DEST,grade(),bool(sys.argv[1:])))
