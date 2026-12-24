"""Reconstruct the first three REFRESH99 changes together without predictor imports.

The stream policy processes every raw constant-size and onset call in arrival
order. Only the scorer reads reference labels. Both selector clocks use the
same measured exchange time stored in the series 98 trace. The digest hashes
one offset byte and one decision byte per request in the recorded run order.
"""
from bisect import bisect_left, bisect_right
from collections import Counter, deque
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from audit98 import DUE, HORIZON, METHODS, MODES, PROFILES, check, read, records

STEP = 50_000_000
PERIOD = 4*STEP
STATES = ('hit','wrong','unknown','late')
FIELDS = ('n',*STATES,'use_n',*('use_'+v for v in STATES),
          'first','first_hit','first_wrong','use_first','use_first_wrong',
          'false_routine','false_active','use_false_routine','use_false_active',
          'use_as_0','use_as_4','deadline','wholly_routine','routine_alert')


def decide(calls,onset,recent):
    """Return None while waiting. A completed ambiguous reply is 6."""
    check(1<=len(calls)<=3)
    last = calls[-1]
    live = set(calls)-{6}
    if len(calls)==1:
        if last in (4,6) or last!=onset or (last==0 and recent):
            return None
        return last
    clash = len(live)>1
    if len(calls)==2:
        if clash and 4 in live:
            return 6
        if last==6 or (last==4 and onset!=4):
            return None
        if last==0 and recent and calls[0]!=0:
            return None
        return last
    if clash or (last==4 and onset!=4) or (last==0 and recent and calls[-2]!=0):
        return 6
    return last


def stream(log):
    """Yield the request time, baseline and candidate (offset,code,receipt)."""
    check(len(log)==477)
    prior = deque(maxlen=4)
    end = 0
    waiting = False
    for i,row in enumerate(log):
        check(len(row)>=5 and type(row[0]) is int and row[0]>0)
        code,onset = row[3:5]
        check(all(type(z) is int and z in range(7) for z in (code,onset)))
        cut = PERIOD+STEP*i
        end = max(cut,end)+row[0]
        tick = i%4
        final = i==len(log)-1
        if not tick:
            check(not waiting)
            waiting = True
            calls = []
            anchor = cut
            baseline = None
            if code==onset and code!=6:
                baseline = (0,code,end)
            elif final:
                baseline = (0,6,end)
        elif tick==1 and baseline is None:
            baseline = (1,code,end)
        if waiting:
            calls.append(code)
            answer = decide(calls,onset,4 in prior or 5 in prior)
            if answer is not None or final:
                check(baseline is not None)
                waiting = False
                yield anchor,baseline,(tick,6 if answer is None else answer,end)
        prior.append(code)
    check(not waiting)


def table():
    return [Counter(dict.fromkeys(FIELDS,0)) for _ in range(6)]


def score(cells,response,t,ts,qs,routine):
    offset,call,end = response
    j = bisect_left(ts,t)-1
    k = bisect_right(ts,end)-1
    timely = end<=t+DUE
    inside = end<HORIZON
    q = qs[j]
    c = cells[q]
    first = j>0 and t-ts[j]<=PERIOD
    outcome = ('unknown' if call==6 else 'wrong' if call!=q else
               'hit' if timely and inside and j==k else 'late')
    c['n'] += 1
    c[outcome] += 1
    c['first'] += first
    c['first_hit'] += first and outcome=='hit'
    c['first_wrong'] += first and outcome=='wrong'
    c['deadline'] += not timely
    c['false_routine'] += q!=0 and call==0
    c['false_active'] += q==0 and call not in (0,6)
    c['wholly_routine'] += routine
    c['routine_alert'] += routine and call not in (0,6)
    if inside:
        actual = qs[k]
        use = cells[actual]
        use['use_n'] += 1
        result = ('unknown' if call==6 else 'wrong' if call!=actual else
                  'hit' if timely else 'late')
        use['use_'+result] += 1
        early = k>0 and end-ts[k]<PERIOD
        use['use_first'] += early
        use['use_first_wrong'] += early and result=='wrong'
        use['use_as_0'] += actual!=0 and call==0
        use['use_as_4'] += actual!=4 and call==4
        use['use_false_routine'] += actual!=0 and call==0
        use['use_false_active'] += actual==0 and call not in (0,6)
    return outcome


def validate(cells,saved):
    check(len(cells)==len(saved)==6)
    for q,row in enumerate(cells):
        for field in FIELDS:
            if type(saved[q][field]) is not int or row[field]!=saved[q][field]:
                raise ValueError((q,field,row[field],saved[q][field]))


def passed(c,prefix):
    n = c[prefix+'n']
    return n>0 and c[prefix+'hit']*5>=4*n and c[prefix+'wrong']*20<=n


def summarize(profiles):
    totals = Counter(dict.fromkeys((*FIELDS,'passed','pass_use','pass_both'),0))
    for p,cells in profiles.items():
        for c in cells:
            for prefix in ('','use_'):
                check(c[prefix+'n']==sum(c[prefix+v] for v in STATES))
            c['passed'] = passed(c,'')
            c['pass_use'] = passed(c,'use_')
            c['pass_both'] = c['passed'] and c['pass_use']
            totals.update(c)
    return totals


def analyze(mode,truth):
    data = read(mode+'98_trace')
    saved = read(mode+'98_result')
    digest = sha256((HERE/(mode+'98_trace.json')).read_bytes().replace(b'\r\n',b'\n')).hexdigest()
    check(data['mode']==saved['mode']==mode and data['methods']==METHODS)
    check(digest==saved['trace'] and len(data['runs'])==252 and data['selection']==saved['selection'])
    check({uid for uid,_ in data['runs'][36:]}==set(truth) and len(truth)==216)
    base = {p:table() for p in PROFILES}
    profiles = {p:table() for p in PROFILES}
    pair = Counter(dict.fromkeys((a+'_'+b for a in STATES for b in STATES),0))
    offsets = [0,0,0]
    choices = sha256()
    alerts = 0
    for uid,log in data['runs'][36:]:
        p,ts,qs,routine = truth[uid]
        check(len(ts)==len(qs)>0 and ts[0]<PERIOD and list(ts)==sorted(set(ts)))
        check(all(type(q) is int and q in range(6) for q in qs))
        check(not routine or set(qs)=={0})
        flagged = False
        for t,old,new in stream(log):
            a = score(base[p],old,t,ts,qs,routine)
            b = score(profiles[p],new,t,ts,qs,routine)
            pair[a+'_'+b] += 1
            offsets[new[0]] += 1
            choices.update(bytes(new[:2]))
            flagged |= routine and new[1] not in (0,6)
        alerts += flagged
    for p in PROFILES:
        validate(base[p],saved['profiles'][p]['selective_constant'])
    totals = summarize(profiles)
    control = summarize(base)
    check(totals['n']==control['n']==sum(pair.values())==sum(offsets)==25920)
    for field in control:
        check(control[field]==saved['r06']['selective_constant'][field])
    for a in STATES:
        check(control[a]==sum(pair[a+'_'+b] for b in STATES))
        check(totals[a]==sum(pair[b+'_'+a] for b in STATES))
    return dict(trace=digest,choices_sha256=choices.hexdigest(),totals=totals,
                profiles=profiles,offset_counts=offsets,control_to_candidate=pair,
                alert_runs=alerts)


def run(folder):
    truth = records(folder,'r06')
    return {mode:analyze(mode,truth) for mode in MODES}


if __name__=='__main__':
    root,*flags = sys.argv[1:]
    check(flags in ([],['--write']))
    output = run(Path(root))
    if flags:
        with (HERE/'audit99_result.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(output,f,sort_keys=True,indent=1)
            f.write('\n')
    else:
        check(output==read('audit99_result'))
    for mode,row in output.items():
        print(mode,row['choices_sha256'],row['offset_counts'],row['totals']['pass_both'])
    print(sum((Counter(r['totals']) for r in output.values()),Counter()))
