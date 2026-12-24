"""Holder-side evaluation. No condition, label or clock record enters inference."""
import argparse
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from phase_replay.blind_timing import (CUT,LIMIT,MODELS,digest,pack,parse,score,read_labels,
                                      roster,key,require,receiver,validated,total)


def schedule_pin(spec):
    """Commit the design before any bindings have been audited."""
    tasks = [{k:row[k] for k in ('session','task','condition')} for row in spec['tasks']]
    return digest(pack(dict(version='phase-schedule/1',conditions=spec['conditions'],tasks=tasks)))


def allocation(blob,pin,counts,schedule_sha256):
    require(digest(blob)==pin)
    spec = parse(blob)
    require(type(spec) is dict and set(spec)=={'version','conditions','tasks'} and
            spec['version']=='phase-conditions/1' and type(spec['conditions']) is list and
            spec['conditions'] and type(spec['tasks']) is list)
    names = spec['conditions']
    require(all(type(s) is str and re.fullmatch('[a-z0-9_]{1,48}',s) for s in names)
            and len(names)==len(set(names)))
    mapping = {}
    for item in spec['tasks']:
        require(type(item) is dict and set(item)=={'session','task','condition','binding_verified'})
        scope = key(item)
        require(scope in counts and scope not in mapping and item['condition'] in names and
                type(item['binding_verified']) is bool)
        mapping[scope] = (item['condition'],item['binding_verified'])
    require(mapping.keys()==counts.keys())
    require(schedule_pin(spec)==schedule_sha256)
    return names,mapping


def first_hits(spans,answers,times):
    """Bounds on first receipt before next state, including those later than 250 ms."""
    out = []
    for (_,_,prev),(start,stop,q) in zip(spans,spans[1:]):
        if q is None or prev is None:
            continue
        limits = []
        for j in (0,1):
            values = [times[i-1][j]-start for i in range(start//CUT+1,(stop-1)//CUT+1)
                      if answers[i-1]==q and times[i-1] is not None and times[i-1][j]<stop]
            limits.append(min(values,default=None))
        lo,hi = limits
        kind = ('within' if hi is not None and hi<=LIMIT else
                'late' if lo is not None and lo>LIMIT and hi is not None else
                'no_match' if lo is None else 'uncertain')
        out.append(dict(start_ns=start,from_phase=prev,to_phase=q,duration_ns=stop-start,
                        first_possible_ns=lo,first_guaranteed_ns=hi,status=kind))
    return out


def rule(n,lo,hi,excluded,incomplete):
    if not n:
        return 'absent'
    if incomplete:
        return 'incomplete'
    if 20*excluded>n or 5*hi<4*n:
        return 'fail'
    if 5*lo<4*n:
        return 'clock_uncertain'
    return 'met_counts'


def check_groups(plan,pin,answers,sealed,labels,reference_pin,receipt,receipt_pin,groups,groups_pin,
                 schedule_sha256):
    names,mapping = allocation(groups,groups_pin,roster(parse(plan)),schedule_sha256)
    report = score(plan,pin,answers,sealed,labels,reference_pin,receipt,receipt_pin)
    refs = read_labels(labels,roster(parse(plan)))
    rows = {(key(row),row['window']):row for row in parse(answers)['rows']}
    mode,clock = receiver(receipt,rows,pin,sealed)
    by_name = {s:[] for s in names}
    for task in report['tasks']:
        scope = key(task)
        name,ok = mapping[scope]
        task.update(condition=name,binding_verified=ok,first={})
        by_name[name].append(task)
        indices = range(1,refs[scope][-1][1]//CUT+1)
        for m in MODELS:
            first = first_hits(refs[scope],[validated(rows[scope,i]['answers'][m],m) for i in indices],
                               [clock.get((scope,i,m)) for i in indices])
            t = task['scores'][m]
            require(len(first)==t['changes'] and sum(x['status']=='within' for x in first)==
                    t['transition_lower'] and sum(x['first_possible_ns'] is not None and
                    x['first_possible_ns']<=LIMIT for x in first)==t['transition_upper'])
            task['first'][m] = first
    summary = {}
    for name,part in by_name.items():
        scores = {}
        missing = sum(not task['binding_verified'] for task in part)
        for m in MODELS:
            t = total(part,m) if part else {}
            incomplete = bool(missing or t.get('no_reference',0) or t.get('no_reference_ns',0))
            results = []
            for q in range(6):
                n,lo,hi,e = (t[k][q] if t else 0 for k in
                             ('denominators','timely_lower','timely_upper','excluded'))
                status = rule(n,lo,hi,e,incomplete)
                results.append(dict(q=q,n=n,lower=lo,upper=hi,excluded=e,
                    ambiguous=t['ambiguous'][q] if t else 0,required=(4*n+4)//5,
                    permitted_errors=n//20,status=status))
            scores[m] = dict(classes=results,missing_receipts=t.get('missing',0),
                             unknown_reference_ns=t.get('no_reference_ns',0),
                             changes=t.get('changes',0),transition_lower=t.get('transition_lower',0),
                             transition_upper=t.get('transition_upper',0))
        summary[name] = dict(tasks=len(part),unverified_bindings=missing,models=scores)
    passed = {m:all(row['status']=='met_counts' for c in summary.values()
                    for row in c['models'][m]['classes']) for m in MODELS}
    return dict(version='phase-conditions-report/1',mode=mode,registration_sha256=groups_pin,
                schedule_sha256=schedule_sha256,conditions=summary,details=report,
                all_counts_met=passed,receiver_counts_met=passed if mode=='receiver' else None)


if __name__=='__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    for item in ('plan','plan_pin','answers','answers_pin','labels','labels_pin','clock','clock_pin',
                 'groups','groups_pin','schedule_pin','dest'):
        cli.add_argument(item,type=str if item.endswith('_pin') else Path)
    a = cli.parse_args()
    result = pack(check_groups(a.plan.read_bytes(),a.plan_pin,a.answers.read_bytes(),a.answers_pin,
                a.labels.read_bytes(),a.labels_pin,a.clock.read_bytes(),a.clock_pin,
                a.groups.read_bytes(),a.groups_pin,a.schedule_pin))
    with a.dest.open('xb') as f:
        f.write(result)
    print(digest(result))
