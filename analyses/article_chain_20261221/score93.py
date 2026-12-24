"""Recompute all three predictions and compare only after delivery with archived truth."""
from bisect import bisect_left
from collections import Counter
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure92
import measure93
from measure93 import (measure90, data, streams, MODES, METHODS, DENSE, SOURCES, slices,
                       code, check, sha, HERE, PIN, threadpool_limits, load, DensityStream, predict)
from score90 import paired_lag, families, ns, timeline, PROFILES, write, read, match
from risk89 import paired
from score91 import age_groups, compare_routine, timely, outcome


from score92 import transition_detail


def extensions(rows):
    # Only the new heads report scores in a previously empty window.
    counts=Counter()
    for r in rows:
        for i in range(0,len(r['calls']),4):
            if not r['extended'][i]:
                continue
            q,c=r['labels'][i],r['calls'][i]
            check(r['original'][i]==6,'unexpected extension')
            counts['n']+=1
            counts[outcome(q,c,timely(r,i))]+=1
            counts['false_active']+=int(q==0 and c not in (0,6))
    return dict(counts)


def reconstruct(archive,mode,path):
    log = read(path)
    check(log['selection']==PIN and log['methods']==list(METHODS) and log['mode']==mode and
          log['script']==sha(Path(measure93.__file__)) and
          log['protocol']==sha(Path(measure90.__file__)) and log['jitter']==sha(HERE/'jitter89.py'),
          'protocol changed')
    prevfile = HERE/(mode+'92_trace.json')
    check(sha(prevfile)==read(HERE/(mode+'92_result.json'))['trace'],'prior trace digest')
    prev = read(prevfile)
    check(prev['mode']==mode and prev['selection']==measure92.PIN and
          prev['methods']==list(measure92.METHODS),'prior')
    words,base,vocabulary,heads = load(PIN)
    states = DensityStream(words,base,vocabulary)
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
        row.update(extended=[a is None and b is not None for a,b in zip(leaders[0],leaders[1],strict=True)],
                   received=[ns(e['received_s']) for e in events],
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
                                detail=transition_detail(rows),extensions=extensions(rows))
    results = {}
    for m in METHODS:
        rows = [r for p in PROFILES for r in groups[p][m]]
        item = paired_lag(rows)
        item['cut_passes'] = sum(len(out[p][m]['cut']['pass_both']) for p in PROFILES)
        item['use_passes'] = sum(x['met'] for p in PROFILES for x in out[p][m]['at_use']['classes'])
        item['age'] = age_groups(rows)
        item['extensions'] = extensions(rows)
        item['false_routine_changes'] = compare_routine(rows)
        check(item['transitions']['all']['n']==2594,'transition count')
        results[m] = item
    changes = [dict(t,original=s['calls']) for p in PROFILES for s,t in
               zip(groups[p]['density'],groups[p]['recurrence'],strict=True)]
    from risk89 import anchors
    return dict(selection=PIN,mode=mode,trace=sha(path),events=seen,
                r06=results,r05_test=out.pop('r05_test'),profiles=out,
                density_to_recurrence=paired([anchors(r) for r in changes]))


if __name__=='__main__':
    root,mode,*flags = sys.argv[1:]
    check(mode in MODES and flags in ([],['--write']),'mode')
    target = HERE/(mode+'93_result.json')
    with threadpool_limits(limits=1):
        output = score(data(Path(root)),mode,HERE/(mode+'93_trace.json'))
    if flags:
        write(target,output)
    else:
        match(output,read(target))
    for k,r in output['r06'].items():
        print(mode,k,r['cut_passes'],r['use_passes'],sum(r['cut']['timely']),r['cut']['false_routine'],
              r['at_use']['wrong'],r['transitions']['back']['latest'])
