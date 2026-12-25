"""Only after locking responses: compare stream state and inferred line separately."""
from bisect import bisect_right
from collections import Counter, defaultdict
from decimal import Decimal
from hashlib import sha256
from pathlib import Path
import random
import sys
import measure135 as m
from prepare135 import (HERE, ref, CONTROLS, HEADS, N, pack, digest, read, check, save,
                        targets, encode, partition)

UNIT = 10**12
DUE = 250000000 * UNIT
EXTRA = 1000000 * UNIT
PAIR_TYPES = ('0_3','0_5','3_3','5_5')


def clock(t):
    x = Decimal(str(t)) * 10**21
    check(x == int(x))
    return int(x)


def truth(r):
    labels = targets(r)
    returns = [sorted(clock(c['time_s']) for c in r['clients'] if c['actor']==who)
               for who in ref.ACTORS]
    stop = clock(r['observation_end_s'])
    stamps = [clock(x['time_s']) for x in r['truth']]
    endings, intervals, seen = {}, {}, set()
    for i, (line, phase) in labels.items():
        event = r['events'][i]
        at = clock(event['received_s'])
        j = bisect_right(stamps,at)-1
        check(j>=0 and r['truth'][j]['state']==phase)
        intervals[i] = j
        bound = min(stop, stamps[j+1] if j+1<len(stamps) else stop, at+DUE)
        client = None
        if line is not None:
            times = returns[line]
            client = times[bisect_right(times,at)]
            check(client not in seen and client>at)
            seen.add(client)
        endings[i] = bound, client
    return labels, endings, intervals


def matches(r, labels, intervals):
    bins = {key:defaultdict(lambda:([],[])) for key in PAIR_TYPES}
    for _,i,e in m.p.events(r):
        if i not in labels or e['method']!='GET' or e['status']!=200:
            continue
        actor, q = labels[i]
        if actor is None:
            continue
        sig = tuple(e[k] for k in ('target','path','method','status','bytes'))
        for key in PAIR_TYPES:
            left,right = map(int,key.split('_'))
            if (left,right)[actor]==q:
                bins[key][(sig,intervals[i] if left==right else None)][actor].append(i)
    return {key:[(a,b) for l,r in pairs.values() for a,b in zip(l,r)] for key,pairs in bins.items()}


def times(row, tape, mode, rng):
    costs, guesses = m.decoded(tape)
    seen, obj = {}, {}
    stamp, out, ready = sha256(), {}, 0
    for (i,e),v,dt in zip(m.observed(row,mode,rng),guesses,costs,strict=True):
        check(type(dt) is int and dt>0 and len(v)==len(N) and all(
            type(q) is int and 0<=q<=n and type(p) is int and -1<=p<=1000000
            for (q,p),n in zip(v,N,strict=True)))
        wire = encode(e,seen,obj)
        stamp.update(pack(wire))
        stamp.update(pack((wire.at,v)))
        t = clock(e['received_s'])
        ready = max(ready,t) + dt*UNIT
        out[i] = (ready,v)
    check(stamp.hexdigest()==tape[0])
    return out


def score_one(truth, n, result, ready, end, client):
    if result is None:
        return 'lost'
    q,p = result
    if q==n:
        return 'uncertain'
    if q!=truth:
        return 'wrong'
    if ready>=end:
        return 'late'
    if client is None:
        return 'unverified_return'
    if ready>=client:
        return 'after_return'
    if ready+EXTRA>=min(end,client):
        return 'early'
    return 'early_plus1'


def tag(state):
    if state=='early_plus1':
        return {'correct','at_phase','at_client','plus1'}
    if state=='early':
        return {'correct','at_phase','at_client'}
    if state in ('after_return','unverified_return'):
        return {'correct','at_phase'}
    if state=='late':
        return {'correct'}
    return {state}


def gates(table):
    n = sum(table.values())
    right = table['early']+table['early_plus1']
    phase = right+table['after_return']+table['unverified_return']
    errors = table['wrong']
    return dict(n=n, by_return=right, by_phase=phase, wrong=errors,
                pass_return=n>0 and 5*right>=4*n and errors*20<=n,
                pass_phase=n>0 and 5*phase>=4*n and errors*20<=n)


def run(folder, part, mode):
    stem = m.name(part,mode)+'_trace'
    pin = read('pins135')[stem+'.json']
    check(digest(HERE/(stem+'.json'))==pin)
    doc = read(stem)
    check(doc['meta']==m.metadata(part,mode))
    rng = random.Random(1350000+100*m.SETS.index(part)+m.MODES.index(mode))
    scores = defaultdict(Counter)
    paired = defaultdict(Counter)
    calibration = defaultdict(Counter)
    groups = defaultdict(Counter)
    stream = Counter()
    details = []
    observed_delays = []
    for r, entry in zip(partition(folder,part),doc['runs'],strict=True):
        ready = times(r, entry, mode, rng)
        labels, endings, intervals = truth(r)
        pairs = matches(r,labels,intervals)
        profile = r['profile'] if part=='r06' else 'all'
        stream['runs'] += 1
        stream['seen_http'] += len(ready)
        stream['direct'] += len(labels)
        hits = {}
        local = Counter()
        for i,(line,q) in labels.items():
            instant,values = ready.get(i,(None,None))
            if instant is not None:
                observed_delays.append(instant-clock(r['events'][i]['received_s']))
            else:
                stream['lost_direct'] += 1
            if line is None:
                stream['unknown_reference'] += 1
            end,client = endings[i]
            hits[i] = {}
            for j,(n,name) in enumerate(zip(N,doc['meta']['columns'],strict=True)):
                target = q if j%2 else line
                if target is None:
                    continue
                value = None if values is None else values[j]
                state = score_one(target,n,value,instant,end,client)
                hits[i][name] = tag(state)
                scores[name][state] += 1
                local[name+'/n'] += 1
                local[name+'/wrong'] += int(state=='wrong')
                local[name+'/early'] += int('at_client' in hits[i][name])
                groups[profile+'/'+name+'/'+str(target)][state] += 1
                if value and value[0]!=n:
                    confidence = value[1]
                    ok = int(target==value[0])
                    b = calibration[name+'/'+str(min(confidence//100000,9))]
                    b.update(n=1, correct=ok, confidence_sum=confidence,
                             squared_gap_sum=(confidence-1000000*ok)**2)
        for key, pairs_here in pairs.items():
            stream[key] += len(pairs_here)
            for i,j in pairs_here:
                for method in CONTROLS:
                    x,y = (hits[i][method+'_'+h] & hits[j][method+'_'+h] for h in HEADS)
                    for h,v in zip(('line','phase','joint'),(x,y,x&y)):
                        c = paired[key+'/'+method+'_'+h]
                        c['n'] += 1
                        c.update(v & {'correct','at_phase','at_client','plus1'})
        details.append(dict(profile=profile, counts=local))
    checks = {}
    for profile in sorted({d['profile'] for d in details}):
        for name,n in zip(doc['meta']['columns'],N,strict=True):
            for q in range(n):
                key = profile+'/'+name+'/'+str(q)
                checks[key] = gates(groups[key])
    for name in doc['meta']['columns']:
        check(scores[name].total()==stream['direct']-(stream['unknown_reference'] if name.endswith('_line') else 0))
    delay = sorted(observed_delays)
    check(len(delay)==stream['direct']-stream['lost_direct'])
    def passed(name):
        return all(v['pass_return'] for k,v in checks.items() if k.split('/')[1].startswith(name+'_'))
    def wins(method):
        return all(paired[key+'/context_joint']['at_client']>paired[key+'/'+method+'_joint']['at_client']
                   for key in PAIR_TYPES)
    return dict(sha256=pin, mode=mode, part=part, population=stream, totals=scores, groups=groups,
                checks=checks, paired=paired, calibration=calibration, by_run=details,
                accepted=passed('context') and (part!='r06' or (wins('action') and wins('order'))),
                delay_ns_floor=dict(middle=[delay[(len(delay)-1)//2]//UNIT,delay[len(delay)//2]//UNIT],
                                    p95=delay[(95*len(delay)-1)//100]//UNIT, maximum=delay[-1]//UNIT))


if __name__ == '__main__':
    folder, part, *flags = sys.argv[1:]
    check(flags in ([],['--write']) and part in m.SETS)
    for mode in m.MODES:
        doc = run(Path(folder),part,mode)
        print(part,mode,doc['population'],doc['accepted'],flush=True)
        save(m.name(part,mode)+'_result',doc,flags)
