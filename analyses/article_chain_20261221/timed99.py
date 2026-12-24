"""Verify the clock, choices and both phase references for the actual worker loop."""
from collections import Counter
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from score99 import (score, blank, finish, write, sha, MODES, START, STEP, HORIZON,
                     PROFILES, read, require, PIN, HERE, replay)
from audit98 import records
from cadence85 import quantile
from queued99 import receipt


def timing(rows, expected):
    require(len(rows)==477 and len(expected)==120,'length')
    free = 0
    busy = []
    outcomes = []
    for i,(lag,total,call) in enumerate(rows):
        require(type(total)==int and type(lag)==int and total>=lag>0 and
                type(call)==int and -1<=call<=6,'response')
        tick = i+4
        if free>tick*STEP:
            busy.append(free-tick*STEP)
        parsed = receipt(tick,free,lag)
        free = receipt(tick,free,total)
        if call!=-1:
            j = len(outcomes)
            require(j<len(expected) and expected[j]==(i,call) and i//4==j,'live prediction')
            outcomes.append((i,call,parsed,free))
    require(len(outcomes)==120,'missing decision')
    return outcomes,busy


def summary(mode,truth):
    scheduled = mode not in ('burst','joint')
    name = mode+('99_queued' if scheduled else '99_trace')
    script = 'queued99.py' if scheduled else 'measure99.py'
    measured = read(name)
    prior = read(mode+'98_trace')
    require(measured['prior']==sha(HERE/(mode+'98_trace.json')) and
            measured['mode']==prior['mode']==mode and measured['model']==prior['selection']==PIN and
            measured['files']=={s:sha(HERE/s) for s in ('live99.py',script,'refresh99.py')},'inputs')
    tables = {k:{p:blank() for p in PROFILES} for k in ('parsed','validated')}
    lag = {k:[] for k in tables}
    wait = []
    seen = set()
    for pos,((uid,rows),(other,log)) in enumerate(zip(measured['runs'],prior['runs'],strict=True)):
        require(other==uid,'different order')
        choices,busy = timing(rows,replay(log,'primary'))
        require(scheduled or not busy,'oversubscribed legacy clock')
        if pos<36:
            continue
        require(uid not in seen,'duplicate')
        seen.add(uid)
        wait.extend(busy)
        p,ts,qs,routine = truth[uid]
        for j,(i,call,parsed,validated) in enumerate(choices):
            t = (j+1)*START
            for key,at in (('parsed',parsed),('validated',validated)):
                score(tables[key][p],ts,qs,t,at,call,routine,i-j*4,HORIZON)
                lag[key].append(at-t)
    require(set(truth)==seen and len(seen)==216,'runs')
    output = dict(trace=sha(HERE/(name+'.json')),previous=measured['prior'],
                  delayed_ticks=len(wait),max_queue_ns=max(wait,default=0))
    for k,profiles in tables.items():
        total = Counter()
        for cells in profiles.values():
            total.update(finish(cells))
        require(total['n']==25920,'population')
        times = lag[k]
        output[k] = dict(totals=total,profiles=profiles,
                         responses_by_deadline=sum(v<=250_000_000 for v in times),
                         median_ns=quantile(times,50),p99_ns=quantile(times,99),maximum_ns=max(times))
    return output


if __name__=='__main__':
    root,*flags = sys.argv[1:]
    truth = records(Path(root),'r06')
    result = {k:summary(k,truth) for k in MODES}
    write('timed99_result',result,flags)
    for k,d in result.items():
        print(k,d['delayed_ticks'],d['validated']['maximum_ns'],d['validated']['totals']['pass_both'])
