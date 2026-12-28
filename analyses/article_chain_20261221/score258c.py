"""Audit the sealed local decisions by observing executions under input changes."""
from collections import Counter, defaultdict
from itertools import combinations
import json
from pathlib import Path
import sys
import live258c as live
from live258c import job,a,HERE,check,MAX_AGE,verify_or_write

DEST = HERE/'score258c.json'
LOCK = '5186d6c1a2a5e51c6c081a7575d9d24d0a13cc34e309f25d814ae8fefbee8acb'


def oracle(run,x,groups):
    """Call the numerical receiver. Never inspect a program's declaration."""
    base = run(x)
    slopes = []
    for i in range(len(x)):
        y = list(x)
        y[i] += 1
        slopes.append(run(y)-base)
    stable = []
    for i,j in combinations(range(len(x)),2):
        if groups[i]==groups[j]:
            y = list(x)
            y[i] += 1
            y[j] -= 1
            stable.append(run(y)==base)
    check(len(slopes)==12 and len(stable)==30 and all(slopes))
    return base,(1 if all(v==1 for v in slopes) else -1,1 if all(stable) else -1)


def describe(items):
    values = sorted(items)
    n = len(values)
    return dict(n=n,min=values[0],max=values[-1],middle=[values[(n-1)//2],values[n//2]],
                p95=values[(95*n+99)//100-1],over_or_equal_250ms=sum(t>=MAX_AGE for t in values))


def grade():
    check(a.c.digest(live.DEST)==LOCK)
    saved = json.loads(live.DEST.read_bytes())
    check(saved['pins']==live.pins() and tuple(saved['faults'])==live.FAULTS)
    trace = iter(live.unpack(saved))
    metrics = defaultdict(Counter)
    intervals = defaultdict(list)
    for key,prior,groups,source,order,variants in job.cases():
        pairs = defaultdict(dict)
        for action in variants:
            times,value,mask,forecasts = next(trace)
            check(prior==mask and tuple(sorted(times))==times)
            base,truth = oracle(job.prepare(order,action),source,groups)
            check(value==base==sum(source))
            available,cut,issued,accepted,applied,end = times
            for field,t in zip(('available','cut','issued','accepted','application','end'),
                               times,strict=True):
                intervals[field].append(t)
            intervals['available_to_accept'].append(accepted-available)
            intervals['cut_to_issue'].append(issued-cut)
            group = {(1,1):'sum',(-1,1):'other_sum',(-1,-1):'within_group'}[truth]
            # With exactly these fixtures all coefficients are nonzero and
            # the observed result equals the commissioned sum on initial input.
            for arm,(order_ok,owner_ok,updated) in zip(
                    ('measured',)+live.FAULTS+('same_fields','same_number'),
                    forecasts+((1,1,mask),(1 if value==sum(source) else -1,1,mask)),strict=True):
                check(updated & mask==mask)
                unknown = order_ok==0 or owner_ok==0
                correct = (order_ok,owner_ok)==truth
                pairs[arm][group] = correct
                cell = metrics[arm+'/'+group]
                cell.update(n=1,correct=int(correct),unknown=int(unknown),
                    wrong=int(not unknown and not correct),
                    prior_excludes_routine=int(not mask&1),
                    excludes_routine=int(not updated&1),
                    single_routine=int(updated==1),changed=int(updated!=mask),
                    lost_single_routine=int(mask==1 and updated!=1))
                if arm=='measured':
                    cell.update(strict=int(available<cut<=issued<=accepted<applied<MAX_AGE),
                                timely_correct=int(correct and available<cut<=issued<=accepted<applied<MAX_AGE),
                                registered_before=int(accepted<applied),late=int(accepted>=MAX_AGE))
        for arm,points in pairs.items():
            for case in ('other_sum','within_group'):
                metrics[arm+'/pairs/'+case].update(n=1,correct=int(points['sum'] and points[case]))
    check(next(trace,None) is None)
    for arm in pairs:
        for case in points:
            check(metrics[arm+'/'+case]['n']==4844)
    check(metrics['measured/sum']['prior_excludes_routine']==2852)
    return dict(metrics=metrics,intervals_ns={k:describe(v) for k,v in intervals.items()},
                seal=LOCK,script=a.c.digest(Path(__file__)),corporate=None,archive_delivery=None,
                within_group_differences=30*14532,unit_increments=12*14532)


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(DEST,grade(),bool(sys.argv[1:])))
