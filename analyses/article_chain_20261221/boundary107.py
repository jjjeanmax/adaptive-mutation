"""Retrospective audit of evidence at the last cut, independently of label use."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import score107 as s
from outcome107 import chronology, audit_row

METHODS = ('repeated', 'confirm')
FOCUS = ('slower_agent', 2, 100)


def inspect(calls, log, times, clock, ts, qs, profile, wanted):
    counts = defaultdict(Counter)
    for j, (cut, end, call, off, q) in enumerate(calls):
        k = j + off
        stop = cut + off*s.STEP
        s.require(0 <= off <= 2 and end == times[k] and stop == s.START+k*s.STEP,
                  'not the last available cut')
        if end >= s.r.HORIZON:
            continue
        ii = s.prior.bisect_left(ts, cut)-1
        iy = s.prior.bisect_right(ts, end)-1
        s.require(ii >= 0 and iy >= ii, 'reference order')
        actual = qs[iy]
        key = profile, actual, (j % 4)*50
        if key not in wanted:
            continue
        verdict = s.stats.verdict(actual, end, cut, s.r.HORIZON, q)
        c = counts[key]
        c['n'] += 1
        c[verdict] += 1
        if verdict != 'wrong':
            continue
        seen = s.prior.bisect_left(clock[0], stop)
        interval, truth, period = audit_row(clock, ts, qs, end, stop, seen)
        s.require((interval, truth) == (iy, actual), 'wrong phase interval')
        c['as_q'+str(q)] += 1
        c['all_'+period] += 1
        if ii == iy:
            c['same_interval'] += 1
            prefix = 'same_q'+str(q)
            c[prefix] += 1
            c[prefix+'_'+period] += 1
            if not off and log[k][3] == log[k][4] == q:
                c[prefix+'_immediate_agreement'] += 1
                c[prefix+'_immediate_'+period] += 1
    for c in counts.values():
        s.require(c['wrong'] == sum(v for k,v in c.items() if k.startswith('all_'))
                  and c['n'] == sum(c[k] for k in ('hit','late','wrong','unknown')),
                  'receipt partition')
    return counts


def audit(root, mode):
    previous = s.read(mode+'107_result')
    failed = {m:{(p,q,t):v for p,q,t,v in previous['r06'][m]['views']['raw']['failures']}
              for m in METHODS}
    wanted = {FOCUS}.union(*(x.keys() for x in failed.values()))
    refs = s.r.s.records(root, 'r06')
    seen = set()
    totals = {m:defaultdict(Counter) for m in METHODS}
    for i,(rec,events,log,times,pins,_,_) in enumerate(s.inputs(root,mode)):
        if i < 36:
            continue
        uid = rec['run_id']
        s.require(uid in refs and uid not in seen, 'invalid stream')
        seen.add(uid)
        profile,ts,qs,_ = refs[uid]
        if all(profile != p for p,_,_ in wanted):
            continue
        clock = chronology(events)
        for m in METHODS:
            calls = s.old.replay(log,times,m,pins.get(m),selector=s.select)
            for key, part in inspect(calls,log,times,clock,ts,qs,profile,wanted).items():
                totals[m][key].update(part)
    s.require(seen == set(refs), 'incomplete replay')
    for m in METHODS:
        s.require(set(totals[m]) == wanted, 'missing phase')
        for key,row in failed[m].items():
            c = totals[m][key]
            s.require(all(c[k] == row['use_'+k] for k in ('n','hit','wrong','late','unknown')),
                      'receipt tally differs')
    if mode == 'chain':
        c = totals['repeated'][FOCUS]
        s.require([c[k] for k in ('n','wrong','as_q1','same_interval','same_q1')] ==
                  [1680,85,76,65,58], 'original q2 comparison changed')
    return dict(trace=previous['trace'], cells=[
        dict(profile=p,phase=q,offset_ms=t,**{m:totals[m][p,q,t] for m in METHODS})
        for p,q,t in sorted(wanted)])


if __name__ == '__main__':
    folder,*flags = sys.argv[1:]
    result = {name:audit(Path(folder),name) for name in ('chain','single','bursts')}
    s.stats.write('boundary107_result', result, flags)
    for name,row in result.items():
        print(name,len(row['cells']))
