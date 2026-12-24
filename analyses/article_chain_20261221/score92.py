"""Recompute all three predictions and compare only after delivery with archived truth."""
from bisect import bisect_left
from collections import Counter
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure91
import measure92
from measure92 import (measure90, data, streams, MODES, METHODS, DENSE, SOURCES, slices,
                       code, check, sha, HERE, PIN, threadpool_limits, load, SupportStream, predict)
from score90 import paired_lag, families, ns, timeline, PROFILES, write, read, match
from risk89 import paired
from score91 import age_groups, compare_routine, timely, outcome


def transition_detail(rows):
    # A true change and the presence of fresh evidence are audit variables
    # only. All answers have already been received by the scorer.
    out = {}
    for r in rows:
        starts = [a for a,_,_ in r['segments']]
        for i in range(0,len(r['calls']),4):
            q,call,t = r['labels'][i],r['calls'][i],r['cuts'][i]
            j = bisect_left(starts,t)-1
            check(j>=0 and q==r['segments'][j][1],'unmatched phase')
            prev = r['segments'][j-1][1] if j else None
            start = starts[j]
            a,b = (bisect_left(r['received'],bound) for bound in (start,t))
            seen = any(x>=start for x in r['occurred'][a:b])
            recent = j>0 and t-start<=200000000
            keys = [f'q{q}',f'q{q}_from_{prev}']
            if recent:
                keys.extend([f'q{q}_first',f'q{q}_first_'+('seen' if seen else 'unseen')])
            for key in keys:
                v = out.setdefault(key,Counter())
                v['n'] += 1
                v['unavailable'] += int(r['leaders'][i] is None)
                v['max_timely'] += int(r['leaders'][i] is not None and timely(r,i))
                v[outcome(q,call,timely(r,i))] += 1
                if call not in (q,6):
                    v['wrong'] += 1
                    v['repeat'] += int(call==prev)
                    v['as_'+str(call)] += 1
                    if not seen:
                        v['wrong_unseen'] += 1
    return {k:dict(v) for k,v in out.items()}


def reconstruct(archive,mode,path):
    log = read(path)
    check(log['selection']==PIN and log['methods']==list(METHODS) and log['mode']==mode and
          log['script']==sha(Path(measure92.__file__)) and
          log['protocol']==sha(Path(measure90.__file__)) and log['jitter']==sha(HERE/'jitter89.py'),
          'protocol changed')
    prevfile = HERE/(mode+'91_trace.json')
    check(sha(prevfile)==read(HERE/(mode+'91_result.json'))['trace'],'prior trace digest')
    prev = read(prevfile)
    check(prev['mode']==mode and prev['selection']==measure91.PIN and
          prev['methods']==list(measure91.METHODS),'prior')
    words,base,vocabulary,heads = load(PIN)
    states = SupportStream(words,base,vocabulary)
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
            check(calls[0]==oldrow[3],'baseline changed')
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
            out[p][m] = dict(paired_lag(rows),by_family=families(rows),
                                detail=transition_detail(rows))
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
               zip(groups[p]['support'],groups[p]['weighted'],strict=True)]
    from risk89 import anchors
    return dict(selection=PIN,mode=mode,trace=sha(path),events=seen,
                r06=results,r05_test=out.pop('r05_test'),profiles=out,
                support_to_weighted=paired([anchors(r) for r in changes]))


if __name__=='__main__':
    root,mode,*flags = sys.argv[1:]
    check(mode in MODES and flags in ([],['--write']),'mode')
    target = HERE/(mode+'92_result.json')
    with threadpool_limits(limits=1):
        output = score(data(Path(root)),mode,HERE/(mode+'92_trace.json'))
    if flags:
        write(target,output)
    else:
        match(output,read(target))
    for k,r in output['r06'].items():
        print(mode,k,r['cut_passes'],r['use_passes'],sum(r['cut']['timely']),r['cut']['false_routine'],
              r['at_use']['wrong'],r['transitions']['back']['latest'])
