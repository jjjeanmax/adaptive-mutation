"""Paired purpose judgments for identical archive use, not phase classification."""
from collections import Counter
from itertools import combinations
import json
import sys
import allocation196 as a
from collect196 import LAB,HERE,check,write,digest
from predict196 import PLANS
from score196 import locked

sys.path.insert(0,str(LAB))
from phase_task_allocation import Allocation,assigned,Task


def eligible(x,y,scope):
    return (x['tools']==y['tools'] and x['common']['name']==y['common']['name']
            and x['common']['size']==y['common']['size'] and scope[x['task']]['extract']
            and scope[y['task']]['extract']
            and scope[x['task']]['extract']['scope']==scope[y['task']]['extract']['scope'])


def same(x,y,plans):
    return ([(e['name'],e['size']) for e in x['prior']]==[(e['name'],e['size']) for e in y['prior']]
            and plans[x['task']]['packages']==plans[y['task']]['packages'])


def compare(x,y,left,right):
    if not left or not right:
        return 'unknown'
    if not left.intersection(x) or not right.intersection(y):
        return 'wrong'
    if left.intersection(y) or right.intersection(x):
        return 'overlap'
    return 'both'


def single(group,meta,allocation,receiver,plans):
    tasks = {r['task']:r for r in meta['rows'] if r['task'] in allocation}
    keys = sorted(tasks)
    out = Counter(tasks=len(keys))
    paired = Counter()
    strict = Counter()
    rows = {}
    check(tasks.keys()==allocation.keys())
    for k in keys:
        d = allocation[k]
        t = Task('archive',group,meta['build'],k,'worker','0')
        at = tasks[k]['common']['at']
        origin,job = (Allocation(t,frozenset(d[name]),None) for name in ('scheduler','dispatch'))
        pred = assigned(t,origin,job,at=at)
        out['has_link'] += d['links']==1
        out['observed_in_time'] += bool(pred.available)
        out[pred.reason] += 1
        truth = d['observed']
        check(truth and len(truth)==len(set(truth)))
        parts = dict(scheduler=origin.areas,dispatch=job.areas,both=pred.conditional)
        for tag,areas in parts.items():
            out[tag+'_present'] += bool(areas)
            out[tag+'_contains'] += bool(areas.intersection(truth))
            out[tag+'_single'] += len(areas)==1
        rows[k] = t,at,origin,job,truth,parts
    for i,j in combinations(keys,2):
        x,y = tasks[i],tasks[j]
        if not eligible(x,y,receiver):
            continue
        t,at,origin,job,u,sets = rows[i]
        t2,at2,other,next_job,v,others = rows[j]
        is_strict = same(x,y,plans)
        counts = Counter(pairs=1,distinct=u[0]!=v[0])
        if u[0]!=v[0]:
            for tag in sets:
                hit = compare(u,v,sets[tag],others[tag])
                counts[tag+'_'+hit] += 1
            if sets['both'] and others['both']:
                counts['known_both'] += 1
                counts['different_count'] += len(sets['both'])!=len(others['both'])
                counts['same_sets'] += sets['both']==others['both']
                counts['disjoint'] += sets['both'].isdisjoint(others['both'])
                counts['different_count_both'] += (len(sets['both'])!=len(others['both']) and
                                     compare(u,v,sets['both'],others['both'])=='both')
            def swap(t,at,original,other_origin,other_job,replace_both):
                return assigned(t,other_origin._replace(task=t) if replace_both else original,
                                other_job._replace(task=t),at=at).conditional
            for both in (True,False):
                a1 = swap(t,at,origin,other,next_job,both)
                a2 = swap(t2,at2,other,origin,job,both)
                counts[('double_' if both else 'single_')+compare(u,v,a1,a2)] += 1
        paired.update(counts)
        if is_strict:
            strict.update(counts)
    return dict(tasks=out,pairs=paired,strict=strict)


def report():
    groups,refs = a.groups()
    raw = (HERE/'allocation196.json').read_bytes()
    check(digest(raw)=='b6c454d7c4bf32558a4fc5f8741ff90faa3ed47b1c5d99bdfb3656c5ff75970c')
    allocations = json.loads(raw)
    extra,_ = a.verify()
    first = locked('dispatch196',PLANS)
    result = {}
    for g,v in groups.items():
        check(set(allocations[g])=={r['task'] for r in v['rows'] if refs[r['task']]['family']=='web-platform'})
        part = extra[g]
        result[g] = single(g,v,allocations[g],part['extra'],part.get('lists',first))
    totals = {}
    for tag,names in [('first',a.source().keys()),('transfer',set(groups)-a.source().keys()),('all',groups.keys())]:
        totals[tag] = {k:sum((result[g][k] for g in names),Counter()) for k in ('tasks','pairs','strict')}
    return dict(input_sha256=digest(raw),results=result,totals=totals,corporate_incidents=None)


if __name__=='__main__':
    write('score196e',report(),sys.argv[1:]==['--write'])
