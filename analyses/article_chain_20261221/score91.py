"""Recompute all three predictions and compare only after delivery with archived truth."""
from bisect import bisect_left
from collections import Counter
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure91
from measure91 import (measure90, data, streams, MODES, METHODS, DENSE, SOURCES, slices,
                       code, check, sha, HERE, PIN, threadpool_limits, load, TransitionStream, predict)
from score90 import paired_lag, families, ns, timeline, PROFILES, write, read, match
from cadence85 import LIMIT
from risk89 import paired


def timely(r,i):
    t = r['arrivals'][i]
    return t<r['stops'][i] and t<=r['cuts'][i]+LIMIT


def outcome(q,call,ontime):
    if call==6:
        return 'unknown'
    if call==q:
        return 'timely' if ontime else 'late'
    return 'false_routine' if call==0 else 'other_wrong'


def compare_routine(rows):
    before,after = Counter(),Counter()
    for r in rows:
        for i in range(0,len(r['calls']),4):
            q = r['labels'][i]
            a,b = r['original'][i],r['calls'][i]
            if q>0 and a==0:
                before[outcome(q,b,timely(r,i))] += 1
            if q>0 and b==0 and a!=0:
                after[outcome(q,a,timely(r,i))] += 1
    return dict(old=dict(before),new=dict(after))


def age_groups(rows):
    result = {}
    for r in rows:
        starts = [a for a,_,_ in r['segments']]
        for i in range(0,len(r['calls']),4):
            q,call,t = r['labels'][i],r['calls'][i],r['cuts'][i]
            j = bisect_left(starts,t)-1
            check(j>=0 and q==r['segments'][j][1],'truth')
            start = starts[j]
            a,b = (bisect_left(r['received'],bound) for bound in (start,t))
            seen = any(x>=start for x in r['occurred'][a:b])
            age = t-start
            group = 'first200' if age<=200000000 else 'next600' if age<=800000000 else 'after800'
            key = f'q{q}_{group}_'+('seen' if seen else 'unseen')
            counter = result.setdefault(key,Counter())
            counter['n'] += 1
            counter[outcome(q,call,timely(r,i))] += 1
            if call!=6 and call!=q and j and call==r['segments'][j-1][1]:
                counter['previous'] += 1
            if call==6 and r['leaders'][i]==q:
                counter['correct_leader_unknown'] += 1
    check(sum(v['n'] for v in result.values())==120*len(rows),'age denominator')
    return {k:dict(v) for k,v in result.items()}


def reconstruct(archive,mode,path):
    log = read(path)
    check(log['selection']==PIN and log['methods']==list(METHODS) and log['mode']==mode and
          log['script']==sha(Path(measure91.__file__)) and
          log['protocol']==sha(Path(measure90.__file__)) and log['jitter']==sha(HERE/'jitter89.py'),
          'protocol changed')
    prevfile = HERE/(mode+'90_trace.json')
    check(sha(prevfile)==read(HERE/(mode+'90_result.json'))['trace'],'prior trace digest')
    prev = read(prevfile)
    check(prev['mode']==mode and prev['selection']==measure90.PIN and
          prev['methods']==list(measure90.METHODS),'prior')
    words,base,heads = load(PIN)
    states = TransitionStream(words,base)
    groups = {p:{m:[] for m in METHODS} for p in ('r05_test',*PROFILES)}
    seen = [Counter(), Counter()]
    for n,((r,_,events),(rid,obs),(pid,old)) in enumerate(zip(
            streams(archive,mode),log['runs'],prev['runs'],strict=True)):
        check(r['run_id']==rid==pid,'record order')
        counts = seen[int(n>=36)]
        counts['kept'] += len(events)
        counts['removed'] += len(r['events'])-len(events)
        counts['after_horizon'] += sum(e['received_s']>=DENSE[-1] for e in events)
        key = ('audit',str(n))
        probs,leaders = [[[] for m in METHODS] for _ in range(2)]
        for (t,batch),(lag,*calls),oldrow in zip(slices(events,DENSE),obs,old,strict=True):
            counts['available'] += len(batch)
            answers = predict(states,heads,key,t,batch,SOURCES)
            check([code(x.possible) for x in answers]==calls,'disagreement')
            check(calls[0]==oldrow[2],'baseline changed')
            counts['checked_calls'] += 1
            for j,d in enumerate(answers):
                if d.probabilities:
                    p = max(d.probabilities)
                    leaders[j].append(d.probabilities.index(p))
                    probs[j].append(p)
                else:
                    leaders[j].append(None)
                    probs[j].append(None)
        states.close(key)
        group = groups['r05_test' if n<36 else r['profile']]
        row = timeline(r,DENSE,[(v[0],v[1]) for v in obs])
        row.update(received=[ns(e['received_s']) for e in events],
                   occurred=[ns(e['occurred_s']) for e in events],original=row['calls'])
        for i,m in enumerate(METHODS):
            group[m].append(dict(row,calls=[v[1+i] for v in obs],probs=probs[i],leaders=leaders[i]))
    for c in seen:
        check(c['kept']==c['available']+c['after_horizon'],'event denominator')
    return groups,[dict(c) for c in seen]


def score(archive,mode,path):
    groups,seen = reconstruct(archive,mode,path)
    out = {}
    for p,by in groups.items():
        out[p] = {}
        for m,rows in by.items():
            check(len(rows)==(36 if p=='r05_test' else 72),'population')
            out[p][m] = dict(paired_lag(rows),by_family=families(rows))
    results = {}
    for m in METHODS:
        rows = [r for p in PROFILES for r in groups[p][m]]
        item = paired_lag(rows)
        item['cut_passes'] = sum(len(out[p][m]['cut']['pass_both']) for p in PROFILES)
        item['use_passes'] = sum(x['met'] for p in PROFILES for x in out[p][m]['at_use']['classes'])
        item['age'] = age_groups(rows)
        item['false_routine_changes'] = compare_routine(rows)
        check(item['transitions']['all']['n']==2594,'transition count')
        results[m] = item
    changes = [dict(t,original=s['calls']) for p in PROFILES for s,t in
               zip(groups[p]['snapshot'],groups[p]['transition'],strict=True)]
    from risk89 import anchors
    return dict(selection=PIN,mode=mode,trace=sha(path),events=seen,
                r06=results,r05_test=out.pop('r05_test'),profiles=out,
                snapshot_to_transition=paired([anchors(r) for r in changes]))


if __name__=='__main__':
    root,mode,*flags = sys.argv[1:]
    check(mode in MODES and flags in ([],['--write']),'mode')
    target = HERE/(mode+'91_result.json')
    with threadpool_limits(limits=1):
        output = score(data(Path(root)),mode,HERE/(mode+'91_trace.json'))
    if flags:
        write(target,output)
    else:
        match(output,read(target))
    for k,r in output['r06'].items():
        print(mode,k,r['cut_passes'],r['use_passes'],sum(r['cut']['timely']),r['cut']['false_routine'],
              r['at_use']['wrong'],r['transitions']['back']['latest'])
