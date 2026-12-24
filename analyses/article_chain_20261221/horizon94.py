"""Post hoc follow-up of recurrence93 errors on the 200 ms r06 grid.

Run horizon94.py with the archive directory to verify the saved counts.
The optional --write flag creates a fresh JSON file and refuses to replace it.

Each anchor is scored against the phase immediately before its scheduled cut.
Errors include all wrong singletons, even if the answer itself arrived late.
The first 200 ms indicator refers to (transition, transition + 200 ms].
An error repeats the previous phase when it names the immediate predecessor
in the reference history, regardless of earlier estimates. The initial interval
has no predecessor. Changes in error horizons count transitions in [cut, due]
before the 24 s record end, with multiplicity across overlapping windows.

The follow-up clock starts at the cut. Only subsequent replies arriving by
the deadline and strictly before any transition or record end are eligible.
The next and last replies include code 6 (uncertain). The singleton measures
skip that code. A switch away includes uncertainty or any wrong class after
a hit. These two causes can overlap. Recovery means the last reply is correct
after a switch away. All later replies belong to separate calls. Overlapping
horizons can count the same later reply more than once. The retrospective
first hit uses reference labels and cannot select a live answer.
"""
from bisect import bisect_left, bisect_right
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from audit91 import DUE, HORIZON, PROFILES, DIGEST, anchors, check, rows, runs, read
from audit93 import METHODS

STEP = 50_000_000
START = 4*STEP
MODEL = METHODS.index('recurrence')
MODES = ('clean','loss','delay','jitter','joint','burst')
LIMITS = range(50,251,50)
FIELDS = ('anchors','timely','late_correct','unknown','errors','error_already_late',
          'error_first200','error_repeated_previous','error_horizon_cut_by_change',
          'error_horizon_cut_by_record','error_full_horizon','changes_in_error_horizons',
          'no_followup','only_unknown_followups','next_correct','first_singleton_correct',
          'ever_correct','never_correct','last_correct','last_unknown','last_wrong',
          'last_singleton_correct','stays_correct','switches_away','returns_to_initial_error',
          'wrong_after_hit','unknown_after_hit','recovers_after_switch') + tuple(
          'first_received_by_'+str(ms)+'ms' for ms in LIMITS)


def receipts(log):
    out = []
    end = 0
    for i,entry in enumerate(log):
        check(len(entry)==len(METHODS)+1 and type(entry[0]) is int and entry[0]>0)
        check(all(type(c) is int and 0<=c<=6 for c in entry[1:]))
        end = max(end,START+i*STEP)+entry[0]
        out.append((end,entry[1+MODEL]))
    return out


def follow(q,prior,t,stop,later):
    """Stop *before* the first new state or record end. The due time is inclusive."""
    calls = []
    for at,c in later:
        if at>=stop or at>t+DUE:
            break
        calls.append((at,c))
    single = [c for _,c in calls if c!=6]
    c = Counter(no_followup=int(not calls),
                only_unknown_followups=int(bool(calls) and not single))
    if calls:
        c['next_correct'] = int(calls[0][1]==q)
        last = calls[-1][1]
        c['last_correct' if last==q else 'last_unknown' if last==6 else 'last_wrong'] = 1
    if single:
        c['first_singleton_correct'] = int(single[0]==q)
        c['last_singleton_correct'] = int(single[-1]==q)
    hit = next((i for i,(_,a) in enumerate(calls) if a==q),None)
    if hit is None:
        c['never_correct'] = 1
        return c
    c['ever_correct'] = 1
    delay = calls[hit][0]-t
    for ms in LIMITS:
        c['first_received_by_'+str(ms)+'ms'] = int(delay<=ms*1_000_000)
    rest = [a for _,a in calls[hit+1:]]
    away = any(a!=q for a in rest)
    c['switches_away' if away else 'stays_correct'] = 1
    c['returns_to_initial_error'] = int(prior in rest)
    c['wrong_after_hit'] = int(any(a not in (q,6) for a in rest))
    c['unknown_after_hit'] = int(6 in rest)
    c['recovers_after_switch'] = int(away and rest[-1]==q)
    return c


def per_run(log,ts,qs):
    arrivals = receipts(log)
    check(len(log)==477 and len(ts)==len(qs) and ts[0]<START)
    cells = [Counter() for _ in range(6)]
    for k,(q,_,valid,calls) in enumerate(anchors(log,ts,qs)):
        t = START*(k+1)
        j = bisect_left(ts,t)-1
        stop = min(HORIZON,ts[j+1]) if j+1<len(ts) else HORIZON
        at,a = arrivals[4*k]
        check(a==calls[MODEL] and valid==(at<stop and at<=t+DUE))
        c = cells[q]
        c['anchors'] += 1
        if a==6 or a==q:
            c['unknown' if a==6 else 'timely' if valid else 'late_correct'] += 1
            continue
        c['errors'] += 1
        c['error_already_late'] += int(not valid)
        c['error_first200'] += int(j>0 and t-ts[j]<=START)
        c['error_repeated_previous'] += int(j>0 and a==qs[j-1])
        n = min(bisect_left(ts,HORIZON),bisect_right(ts,t+DUE))-j-1
        c['changes_in_error_horizons'] += n
        if n:
            c['error_horizon_cut_by_change'] += 1
        elif t+DUE>=HORIZON:
            c['error_horizon_cut_by_record'] += 1
        else:
            c['error_full_horizon'] += 1
        # The response at cut t+250 ms cannot arrive in time (strictly positive lag).
        c.update(follow(q,a,t,stop,arrivals[4*k+1:4*k+6]))
    return cells


def summary(c):
    check(set(c)<=set(FIELDS))
    check(c['anchors']==sum(c[k] for k in ('timely','late_correct','unknown','errors')))
    check(c['errors']==c['never_correct']+c['ever_correct'])
    check(c['errors']==sum(c[k] for k in ('last_correct','last_wrong','last_unknown','no_followup')))
    check(c['errors']==sum(c[k] for k in ('error_horizon_cut_by_change','error_horizon_cut_by_record',
                                         'error_full_horizon')))
    check(c['ever_correct']==c['first_received_by_250ms']==c['stays_correct']+c['switches_away'])
    check(c['last_correct']==c['stays_correct']+c['recovers_after_switch'])
    return {k:c[k] for k in FIELDS}


def compute(root):
    records = runs(root)
    changes = sum(t<HORIZON for _,ts,_ in records.values() for t in ts[1:])
    check(changes==2594)
    result = {}
    for mode in MODES:
        path = HERE/(mode+'93_trace.json')
        saved = read(mode+'93_result')
        digest = hashlib.sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()
        check(saved['trace']==digest)
        logs = rows(mode,93,METHODS,records)
        cells = {p:[Counter() for _ in range(6)] for p in PROFILES}
        for uid,(p,ts,qs) in records.items():
            for cell,run in zip(cells[p],per_run(logs[uid],ts,qs),strict=True):
                cell.update(run)
        by_q = [Counter() for _ in range(6)]
        for p,group in cells.items():
            cut = saved['profiles'][p]['recurrence']['cut']
            for q,c in enumerate(group):
                for key,src in (('anchors','denominators'),('unknown','ambiguous'),
                                ('timely','timely'),('errors','excluded')):
                    check(c[key]==cut[src][q])
                by_q[q].update(c)
        totals = sum(by_q,Counter())
        check(totals['anchors']==25920)
        result[mode] = dict(trace_sha256=digest,total=summary(totals),q0_to_q5=list(map(summary,by_q)),
                            by_profile_q0_to_q5={p:list(map(summary,group)) for p,group in cells.items()})
    return dict(status='retrospective_only',model='recurrence93',archive_sha256=DIGEST,
                anchors_per_run=120,runs=len(records),changes_before_record_end=changes,
                latest='last subsequent delivered message including uncertainty',
                never='no matching later receipt by deadline in same interval, including censored cases',
                cumulative_ms=list(LIMITS),modes=result)


if __name__=='__main__':
    root,*flags = sys.argv[1:]
    check(flags in ([],['--write']))
    result = compute(Path(root))
    if flags:
        with (HERE/'horizon94.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=1,sort_keys=True)
            f.write('\n')
    else:
        check(result==read('horizon94'))
    for mode,data in result['modes'].items():
        c = data['total']
        print(mode,c['errors'],[c['first_received_by_'+str(ms)+'ms'] for ms in LIMITS],
              c['never_correct'],c['last_correct'],c['switches_away'],c['returns_to_initial_error'])
