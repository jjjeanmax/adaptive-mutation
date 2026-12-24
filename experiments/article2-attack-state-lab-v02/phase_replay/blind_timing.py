"""Score observed receiver time separately from the prediction boundary.

A holder must independently vouch for the receiver clock, task identity and
labels. Matching digests establish consistency only. A replay stays a replay.
"""
import argparse
from bisect import bisect_left
from collections import Counter
import math
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
from phase_replay.blind_windows import CUT,MODELS,digest,pack,parse,require,key,roster
from phase_replay.blind_review import review,read_labels,classify

LIMIT = 250_000_000
THRESHOLDS = {'ordered':.86,'background':.88}


def fingerprint(row,name):
    return digest(pack(dict(session=row['session'],task=row['task'],window=row['window'],
                            selection=MODELS[name],answer=row['answers'][name])))


def validated(answer,name):
    call = classify(answer)
    reason = answer['reason']
    p = answer['probabilities']
    require(type(p) is list)
    if reason in ('recovering','missing_source'):
        require(not p)
    else:
        require(reason in ('unseen','empty_window','supported','uncertain'))
        require(len(p)==6 and all(type(x) in (float,int) and 0<=x<=1 for x in p)
                and math.isclose(sum(p),1.,rel_tol=0.,abs_tol=1.e-10))
        if call<6:
            require(p[call]>=THRESHOLDS[name] and p[call]==max(p))
        elif reason=='uncertain':
            require(max(p)<THRESHOLDS[name])
    return call


def receiver(raw, rows, pin, sealed):
    data = parse(raw)
    require(type(data) is dict and set(data)=={'version','mode','plan_sha256',
            'results_sha256','records'} and data['version']=='phase-delivery/1'
            and data['mode'] in ('receiver','retrospective') and type(data['records']) is list
            and data['plan_sha256']==pin and data['results_sha256']==sealed)
    deliveries = {}
    for item in data['records']:
        require(type(item) is dict and set(item)=={'session','task','window','model',
                'decision_sha256','received_ns','error_ns'})
        scope = key(item)
        i,name = item['window'],item['model']
        require(type(i) is int and (scope,i) in rows and name in MODELS)
        ref = (scope,i,name)
        at,err = item['received_ns'],item['error_ns']
        require(ref not in deliveries and item['decision_sha256']==fingerprint(rows[scope,i],name))
        require(type(at) is int and type(err) is int and at>=0 and err>=0 and at+err>=i*CUT)
        # Intersect the interval with the causal lower bound. An interval
        # entirely earlier than the cut violates the clock contract.
        deliveries[ref] = max(i*CUT,at-err),at+err
    return data['mode'],deliveries


def timely(arrival,start,stop):
    if arrival is None:
        return False,False
    lo,hi = arrival
    def passes(t):
        return t<=start+LIMIT and t<stop
    return passes(hi),passes(lo)


def evaluate(spans, calls, delivery):
    n,errors,unknown,lower,upper = [[0]*6 for _ in range(5)]
    ends = [stop for _,stop,_ in spans]
    info = Counter(dict(missing=0,censored=0,no_reference=0,changes=0,
                        transition_lower=0,transition_upper=0,paired_lower=0,paired_upper=0,
                        no_reference_ns=sum(b-a for a,b,q in spans if q is None)))
    for i,call in enumerate(calls,1):
        ref = i*CUT
        _,stop,q = spans[bisect_left(ends,ref)]
        arrival = delivery[i-1]
        info['missing'] += int(arrival is None)
        info['censored'] += int(i==len(calls))
        if q is None:
            info['no_reference'] += 1
            continue
        n[q] += 1
        errors[q] += int(call not in (q,6))
        unknown[q] += int(call==6)
        if call==q:
            sure,possible = timely(arrival,ref,stop)
            lower[q] += int(sure)
            upper[q] += int(possible)
    for (old_start,_,prev),(start,stop,q) in zip(spans,spans[1:]):
        if q is None or prev is None:
            continue
        info['changes'] += 1
        before = (start-1)//CUT
        old = (False,False)
        if before*CUT>old_start and calls[before-1]==prev:
            old = timely(delivery[before-1],before*CUT,start)
        first = start//CUT+1
        last = min((stop-1)//CUT,(start+LIMIT)//CUT)
        hits = [timely(delivery[i-1],start,stop) for i in range(first,last+1) if calls[i-1]==q]
        for j,k in enumerate(('lower','upper')):
            hit = any(value[j] for value in hits)
            info['transition_'+k] += int(hit)
            info['paired_'+k] += int(hit and old[j])
    return dict(info,denominators=n,excluded=errors,ambiguous=unknown,
                timely_lower=lower,timely_upper=upper)


def total(tasks,name):
    parts = [task['scores'][name] for task in tasks]
    out = {}
    for k,v in parts[0].items():
        if isinstance(v,list):
            out[k] = list(map(sum,zip(*(d[k] for d in parts),strict=True)))
        else:
            out[k] = sum(d[k] for d in parts)
    out['met_counts_lower'] = [q for q,n in enumerate(out['denominators']) if n and
                    20*out['excluded'][q]<=n and 5*out['timely_lower'][q]>=4*n]
    return out


def score(plan,pin,answers,sealed,labels,reference_pin,receipt,receipt_pin):
    require(digest(receipt)==receipt_pin)
    boundary = review(plan,pin,answers,sealed,labels,reference_pin)
    refs = read_labels(labels,roster(parse(plan)))
    rows = {(key(row),row['window']):row for row in parse(answers)['rows']}
    mode,clock = receiver(receipt,rows,pin,sealed)
    tasks = []
    for task in boundary['tasks']:
        scope = key(task)
        indices = range(1,refs[scope][-1][1]//CUT+1)
        scores = {}
        for name in MODELS:
            decisions = [validated(rows[scope,i]['answers'][name],name) for i in indices]
            delivery = [clock.get((scope,i,name)) for i in indices]
            scores[name] = evaluate(refs[scope],decisions,delivery)
            require(sum(scores[name]['excluded'])==task['results'][name]['excluded'])
        tasks.append(dict(session=scope[0],task=scope[1],scores=scores))
    return dict(version='phase-timing/1',mode=mode,plan_sha256=pin,results_sha256=sealed,
                reference_sha256=reference_pin,delivery_sha256=receipt_pin,windows=boundary['windows'],
                tasks=tasks,results={n:total(tasks,n) for n in MODELS})


if __name__=='__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    for item in ('plan','plan_pin','answers','answers_pin','labels','labels_pin','clock','clock_pin','dest'):
        cli.add_argument(item,type=str if item.endswith('_pin') else Path)
    a = cli.parse_args()
    result = pack(score(a.plan.read_bytes(),a.plan_pin,a.answers.read_bytes(),a.answers_pin,
                        a.labels.read_bytes(),a.labels_pin,a.clock.read_bytes(),a.clock_pin))
    with a.dest.open('xb') as f:
        f.write(result)
    print(digest(result))
