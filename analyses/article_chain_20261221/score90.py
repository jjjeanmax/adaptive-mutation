"""Audit archived decisions against reference intervals outside the worker."""
from bisect import bisect_left
from collections import defaultdict
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure90
from measure90 import (PIN,DENSE,MODES,METHODS,code,check,sha,HERE,read,
                       load,GapStream,streams,slices,infer,data,SOURCES,threadpool_limits)
from cadence85 import PROFILES,ns,timeline,windows,write
from risk89 import report,match


def false_routine(rows):
    # Label at cut is the left limit, status in [start, end).
    table = [dict(q=q,n=0,under200ms=0,no_new_observation=0) for q in range(6)]
    for row in rows:
        starts = [a for a,_,_ in row['segments']]
        for i in range(0,len(row['calls']),4):
            q = row['labels'][i]
            if not q or row['calls'][i]!=0:
                continue
            t = row['cuts'][i]
            j = bisect_left(starts,t)-1
            check(j>=0 and row['segments'][j][1]==q,'phase boundary')
            start = starts[j]
            left = bisect_left(row['received'],start)
            stop = bisect_left(row['received'],t)
            item = table[q]
            item['n'] += 1
            item['under200ms'] += int(t-start<=200000000)
            item['no_new_observation'] += int(not any(x>=start for x in row['occurred'][left:stop]))
    return table


def families(rows):
    grouped = defaultdict(list)
    for r in rows:
        grouped[r['family']].append(r)
    ok = [0]*6
    support = [0]*6
    for part in grouped.values():
        check(len(part)==2,'paired family')
        result = windows(part,4)
        for q,n in enumerate(result['denominators']):
            support[q] += int(n>0)
            ok[q] += int(q in result['pass_both'])
    return dict(families=len(grouped),support=support,passes=ok)


def paired_lag(rows):
    out = report(rows)
    out['routine_details'] = false_routine(rows)
    check(sum(v['n'] for v in out['routine_details'])==out['cut']['false_routine'],'false routine')
    return out


def reconstruct(archive,mode,path):
    log = read(path)
    check(log['selection']==PIN and log['methods']==list(METHODS) and log['mode']==mode and
          log['jitter']==sha(HERE/'jitter89.py') and log['script']==sha(Path(measure90.__file__)),
          'changed configuration')
    words,models = load(PIN)
    states = GapStream(words)
    groups = {p:{m:[] for m in METHODS} for p in ('r05_test',*PROFILES)}
    seen = [0,0]
    prior = None
    if mode in ('clean','loss','delay'):
        prior = read(HERE/(mode+'89_trace.json'))['runs'][36:]
    elif mode=='jitter':
        prior = read(HERE/'prefix89_timing.json')['runs']
    old = []
    for n,((r,_,events),(rid,obs)) in enumerate(zip(streams(archive,mode),log['runs'],strict=True)):
        check(r['run_id']==rid,'record order')
        seen[int(n>=36)] += len(events)
        key = ('audit',str(n))
        probs,leaders = [[],[]],[[],[]]
        for (t,batch),(lag,*calls) in zip(slices(events,DENSE),obs,strict=True):
            answers = infer(states,models,key,t,batch,SOURCES)
            check([code(x.possible) for x in answers]==calls,'disagreement')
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
        original = [v[1] for v in obs]
        row = timeline(r,DENSE,[(v[0],v[1]) for v in obs])
        row.update(received=[ns(e['received_s']) for e in events],
                   occurred=[ns(e['occurred_s']) for e in events],original=original)
        for i,m in enumerate(METHODS):
            group[m].append(dict(row,calls=[v[1+i] for v in obs],probs=probs[i],leaders=leaders[i]))
        if prior is not None and n>=36:
            uid,prior_calls = prior[n-36]
            check(uid==rid,'baseline mapping')
            old.append(dict(row,calls=[v[3] for v in prior_calls]))
    return groups,old,seen


def score(archive,mode,path):
    groups,old,seen = reconstruct(archive,mode,path)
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
        check(item['transitions']['all']['n']==2594,'transition count')
        results[m] = item
    return dict(selection=PIN,mode=mode,trace=sha(path),events=seen,
                r06=results,r05_test=out.pop('r05_test'),profiles=out,
                prior_routine_details=false_routine(old) if old else None)


if __name__=='__main__':
    root,mode,*flags = sys.argv[1:]
    check(mode in MODES and flags in ([],['--write']),'mode')
    target = HERE/(mode+'90_result.json')
    with threadpool_limits(limits=1):
        output = score(data(Path(root)),mode,HERE/(mode+'90_trace.json'))
    if flags:
        write(target,output)
    else:
        match(output,read(target))
    for k,r in output['r06'].items():
        print(mode,k,r['cut_passes'],r['use_passes'],sum(r['cut']['timely']),r['cut']['false_routine'],
              r['at_use']['wrong'],r['transitions']['back']['latest'])
