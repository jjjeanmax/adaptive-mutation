"""Audit actual accumulator deltas, receipts, reversals, ties and deadlines."""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import sys
import capture268c as t
from capture268c import HERE, a, verify_or_write, check, Event, Binding, resolve

DEST = HERE/'score268c.json'
LOCK = 'd45eee2f2cacda2027fd6170bf27ebfcb454bfdd1a76d15d637911510577ed3e'
ARMS = ('timestamp','last','revision')
EXPECTED = 1024*1025*2049//6


def verify(row):
    initial, task, close, rollback, direction, replicate = row['case']
    mode = row['mode']
    event, = row['journal']
    target, old, new, applied = event
    check(old==0 and new==EXPECTED and target in (1,2))
    check(row['totals']==[[j, EXPECTED if j==target else 0] for j in (1,2)])
    check(row['start']<=row['cut']<=row['end']<=row['used']<=applied<=row['finish'])
    trail = row['committed']
    check(all(x[3]<=y[3] for x,y in zip(trail,trail[1:])))
    sequence = [item for item in trail if item[0]==task]
    check(len(sequence)=={'unchanged':1,'return':3,'before':2,'after':2}[row['change']])
    check(len(trail)==2*len(sequence)+close)
    check(len(set(x[1] for x in sequence))==len(sequence))
    check(sequence[0][2]==(initial if task==1 else 3-initial))
    check(all(x[2]!=y[2] for x,y in zip(sequence,sequence[1:])))
    check(sequence[0][3]<=row['start'])
    if row['change']=='after':
        check(sequence[-1][3]>=row['finish'])
        effective=sequence[0]
    else:
        effective=sequence[-1]
    check(effective[3]<=row['cut'] and effective[2]==target)
    check(row['revision']==(None if mode=='unavailable' else effective[1]))
    batch = tuple(Event(Binding(*k),rev,tick,d,at) for k,rev,tick,d,at in row['inputs'])
    check(all(x.arrived<=row['cut'] and x.second<=x.arrived//10**9 for x in batch))
    check(all(x.arrived<=y.arrived for x,y in zip(batch,batch[1:])))
    key = t.key(task)
    revised = resolve(key,batch,row['revision'],row['cut'])
    check(tuple(row['answers'])==revised)
    tied = resolve(key,tuple(x._replace(second=0) for x in batch),row['revision'],row['cut'])
    check(tied[1:]==revised[1:])
    timely = row['cut'] < row['end'] < min(row['used'],row['start']+250_000_000)
    return target, timely, (*revised,tied.timestamp), int(len({x.second for x in batch})==1)


def score():
    check(a.c.digest(t.DEST)==LOCK)
    raw = json.loads(t.DEST.read_bytes())
    for name,pin in raw['pins'].items():
        check(a.c.digest((a.LAB if name.startswith('phase_') else HERE)/name)==pin)
    check(raw['corporate'] is raw['phase'] is None)
    arms=(*ARMS,'forced_tie')
    calls, matched, later = defaultdict(Counter),defaultdict(Counter),{}
    durations = []
    for row in raw['runs']:
        q, ontime, answers, tied = verify(row)
        mode, change = row['mode'], row['change']
        durations.append(row['end']-row['cut'])
        item = tuple(row['case']),mode,change
        check(item not in later)
        later[item] = q,ontime,answers
        for arm,v in zip(arms,answers,strict=True):
            for name in ('all',change):
                key=f'{mode}/{name}/{arm}'
                calls[key].update(n=1, correct=int(v==q), timely=int(v==q and ontime),
                                  unknown=int(not v),wrong=int(v and v!=q),tied=tied)
    cases = list(product((1,2),(1,2),(False,True),(False,True),(-1,1),range(2)))
    check(len(later)==len(cases)*len(t.MODES)*len(t.CHANGES)==2048)
    for case in cases:
        for mode in t.MODES:
            a1,x,l=later[case,mode,'before']
            a2,y,r=later[case,mode,'after']
            check(a1!=a2 and later[case,mode,'return'][0]==later[case,mode,'unchanged'][0]==a2)
            for name,u,v in zip(arms,l,r,strict=True):
                matched[mode+'/'+name].update(n=1, correct=int((u,v)==(a1,a2)),
                    timely=int(x and y and (u,v)==(a1,a2)), same=int(u==v))
    for k,c in calls.items():
        check(c['correct']+c['unknown']+c['wrong']==c['n'])
        c['passes']=bool(5*c['timely']>=4*c['n'] and 20*c['wrong']<=c['n'])
    durations.sort()
    return dict(calls=calls,pairs=matched,observations=len(durations),
                middle_ns=durations[1023:1025],maximum_ns=durations[-1],
                program=a.c.digest(Path(__file__)),seal=LOCK,corporate=None,phase=None)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(DEST,score(),len(sys.argv)==2))
