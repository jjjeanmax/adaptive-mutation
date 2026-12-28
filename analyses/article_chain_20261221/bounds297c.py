"""Transition denominators and hypothetical delivery. No new physical timing."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import score297 as s
from score297 import a, t, check, HERE, trial, protocol, reference, groups

OUT = HERE/'bounds297c.json'
UNIT = 10**12  # reference clock ticks per nanosecond
LIMIT = 250_000_000 * UNIT
clock = reference.__globals__['clock']


def intervals(rec, refs):
    stop = clock(rec['observation_end_s'])
    times = [clock(x['time_s']) for x in rec['truth']]
    first = set()
    rows = []
    for k,obj in enumerate(rec['truth'][1:],1):
        start = times[k]
        if start >= stop:
            check(obj['reason']=='observation_horizon' and k==len(times)-1)
            continue
        end = min(stop,times[k+1] if k+1<len(times) else stop)
        q = obj['state']
        points = [j for j,r in enumerate(refs) if r[2]=='agent' and start<r[0]<end]
        check(all(refs[j][7]==k and refs[j][3]==q and not refs[j][5] for j in points))
        if points:
            first.add(points[0])
        rows.append((k,q,start,min(end,start+LIMIT),points))
    check(first==groups(refs)[1])
    return rows


def metrics(refs, points, deadline, q, rows, cuts):
    out = Counter(n=1,observed=int(bool(points)))
    candidates = Counter()
    for j in points:
        r,x = refs[j],rows[j]
        flags = s.evaluate(x,1<<q,cuts[j],cuts[j])
        at, returned = r[0],r[9]
        assert at <= returned
        hypothetical = at + x[8]*UNIT
        candidates.update(available=at<deadline,positive=at<min(deadline,returned),
                          before_clock=bool(flags['correct']),
                          correct_available=bool(flags['correct'] and at<deadline),
                          local=bool(flags['strict']),
                          from_transition=bool(flags['strict'] and hypothetical<deadline),
                          by_return=bool(flags['strict'] and hypothetical<min(deadline,returned)))
    out.update({k:int(candidates[k]>0) for k in (
        'available','positive','before_clock','correct_available',
        'local','from_transition','by_return')})
    check(out['by_return'] <= out['positive'] <= out['available'] <= out['observed'])
    check(out['by_return'] <= out['from_transition'] <= out['local'] <= out['before_clock'])
    check(out['from_transition'] <= out['correct_available'] <= out['available'])
    return out


def bounds(root):
    protocol.order.provenance(root)
    prior = s.prior.limits()
    current = s.read(trial,s.LOCK)['runs']
    past = [s.read(f,lock)['runs'] for f,lock in (
        (trial.old.earlier.old,s.prior.LOCK),(trial.old.earlier,s.paired.LOCK))]
    past.extend(s.read(trial.old,s.prev.LOCK)['runs'].values())
    reference_score = json.loads(s.DEST.read_bytes())['time']
    totals = defaultdict(Counter)
    detail = defaultdict(Counter)
    by_mode = defaultdict(Counter)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        if i not in trial.FULL:
            continue
        refs = reference(rec)
        spans = intervals(rec,refs)
        for mode in trial.MODES:
            key = f'{i}/{mode}'
            left,right = [list(trial.unpack(current[k].pop(key))) for k in trial.PATHS]
            cuts = []
            for x,y,v,w,b,d,h in zip(left,right,*(trial.unpack(r.pop(key)) for r in past),
                                       prior[i],strict=True):
                check(x[:4]==y[:4] and b[:4]==d[:4] and x[-3]==y[-3]==v[-3]==w[-3]==b[-3]==d[-3])
                cuts.append(min(h,*x[:4],*v[:4],*w[:4],*b[:4]))
            check(len(cuts)==len(refs))
            for arm,rows in zip(trial.PATHS,(left,right),strict=True):
                for k,q,start,deadline,points in spans:
                    for what,seq in (('first',points[:1]),('any',points)):
                        counts = metrics(refs,seq,deadline,q,rows,cuts)
                        title = f'{arm}/{what}'
                        totals[title].update(counts)
                        totals[f'{title}/{q}'].update(counts)
                        by_mode[f'{title}/{mode}'].update(counts)
                        detail[f'{title}/{i}/{k}/{q}'].update(counts)
    check(not any(past) and not any(current.values()))
    for arm in trial.PATHS:
        for mode in trial.MODES:
            row = by_mode[f'{arm}/first/{mode}']
            baseline = reference_score[arm]['modes'][mode]['first']
            check(row['n']==53 and row['observed']==baseline['n']==48)
            check(row['local']==baseline['strict'] and row['before_clock']==baseline['correct'])
    return dict(pins={p.name:a.c.digest(p) for p in (Path(__file__),HERE/'PLAN297C.md',
                s.DEST,Path(s.__file__),trial.DEST)},totals=totals,by_mode=by_mode,
                detail=detail,archive_delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(t.verify_or_write(OUT,bounds(Path(sys.argv[1])),len(sys.argv)==3))
