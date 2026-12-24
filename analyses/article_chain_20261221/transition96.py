"""Paired error counts by state at request and receipt, with first-cut attribution."""
from bisect import bisect_left, bisect_right
from collections import Counter
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from audit91 import check, runs
from score96 import (MODES, HERE, PROFILES, HORIZON, DUE, read, replies, RULES,
                     START, STEP, schedule, verdict)


def blank():
    return dict(cut=[[0]*7 for _ in range(6)],use=[[0]*7 for _ in range(6)],
                error5=Counter(),first5=Counter(),times5=Counter(),evidence5=Counter(),from4=Counter())


def account(cells,log,ts,qs,visible):
    arrival = schedule(log)
    for i in range(0,len(log),4):
        t = START+i*STEP
        j = bisect_left(ts,t)-1
        answers = dict(zip(RULES,replies(log[i],log[i+1] if i+1<len(log) else None),strict=True))
        for m in RULES:
            c = cells[m]
            off, call = answers[m]
            if j and qs[j]==5 and qs[j-1]==4 and t-ts[j]<=START:
                at = arrival[i+off] if i+off<len(log) else None
                stop = ts[j+1] if j+1<len(ts) else HORIZON
                outcome = verdict(5,at,t,min(stop,HORIZON),call)
                bucket = c['from4']
                bucket['first'] += 1
                bucket[outcome] += 1
                bucket['as4'] += int(call==4)
                bucket['as0'] += int(call==0)
                bucket['deferred'] += off
                state = 'observed' if visible(ts[j],t) else 'empty'
                bucket[state] += 1
                bucket[state+'_'+outcome] += 1
            c['cut'][qs[j]][call] += 1
            if qs[j]==5 and call<5:
                c['error5']['initial' if t-ts[j]<=START else 'later'] += 1
                c['error5']['previous' if j and qs[j-1]==call else 'other'] += 1
            if i+off>=len(log) or arrival[i+off]>=HORIZON:
                continue
            at = arrival[i+off]
            k = bisect_right(ts,at)-1
            c['use'][qs[k]][call] += 1
            if qs[k]==5 and call<5:
                c['first5']['initial' if at-ts[k]<START else 'later'] += 1
                c['first5']['previous' if k and qs[k-1]==call else 'other'] += 1
                c['times5']['changed' if k!=j else 'stable'] += 1
                c['times5']['deferred' if off else 'immediate'] += 1
                observation = t+off*STEP
                if ts[k] >= observation:
                    case = 'not_started_by_cut'
                elif not visible(ts[k],observation):
                    case = 'no_new_event'
                else:
                    case = 'new_event'
                c['evidence5'][case] += 1
                c['evidence5'][case+'_as_'+str(call)] += 1
                if j == k and call == 4:
                    c['evidence5']['same_interval_as_4'] += 1


def macro(cm):
    # Unknown contributes a false negative, never a true positive.
    check(all(sum(r)>0 for r in cm))
    return sum(2*r[q]/(sum(r)+sum(row[q] for row in cm)) for q,r in enumerate(cm))/6


def analyze(mode,records,ref,original):
    from context95 import Received
    from measure96 import streams
    logs = dict(read(mode+'96_trace')['runs'][36:])
    check(set(logs)==set(records))
    cells = {p:{m:blank() for m in RULES} for p in PROFILES}
    seen = set()
    for pos,(record,_,events) in enumerate(streams(original,mode)):
        if pos<36:
            continue
        uid = record['run_id']
        check(uid not in seen)
        seen.add(uid)
        p,ts,qs = records[uid]
        account(cells[p],logs[uid],ts,qs,Received(events).visible)
    check(seen==set(records))
    for p, methods in cells.items():
        for m,c in methods.items():
            for clock,prefix in [('cut',''),('use','use_')]:
                for q,row in enumerate(c[clock]):
                    saved = ref[p][m][q]
                    check(sum(row)==saved[prefix+'n'] and sum(row)-row[q]-row[6]==saved[prefix+'wrong'])
                    check(row[6]==saved[prefix+'unknown'])
                c[clock+'_macro_f1'] = macro(c[clock])
    return cells


if __name__ == '__main__':
    root,*flags = sys.argv[1:]
    check(flags in ([],['--write']))
    records = runs(Path(root))
    ref = {m:read(m+'96_result') for m in MODES}
    from measure96 import data
    original = data(Path(root))
    d = {mode:analyze(mode,records,ref[mode]['profiles'],original) for mode in MODES}
    if flags:
        with (HERE/'transition96.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(d,f,indent=1,sort_keys=True)
            f.write('\n')
    else:
        check(d==read('transition96'))
    for mode,c in d.items():
        x = c['slower_agent']['duration']
        print(mode,x['cut'][5],x['use'][5],dict(x['from4']))
