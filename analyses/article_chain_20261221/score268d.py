"""Audit commitments, paired slot reports, actual application and timing."""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import sys
import zlib
from base64 import b64decode
import capture268d as t
from capture268d import HERE,a,key,Event,Binding,observe,check
from capture268c import verify_or_write,CHANGES
from phase_request_occupied_destination import Observation

DEST = HERE/'score268d.json'
LOCK = 'eba7e991c90595fbdb47c093932b157c4dd1a72b63bad3bef0235b4e1bd423e4'
ARMS = Observation._fields
EXPECTED = 1024*1025*2049//6


def decode(items):
    return tuple(Event(Binding(*k),rev,tick,d,at) for k,rev,tick,d,at in items)



def verify(row):
    initial, task, close, rollback, direction, replicate = row['case']
    mode = row['mode']
    shared = mode in ('shared','shared_missing','misstated_capacity')
    check(row['exclusive']==(not shared or mode=='misstated_capacity'))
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
    check(sequence[0][2]==(initial if task==1 or shared else 3-initial))
    check(all(x[2]!=y[2] for x,y in zip(sequence,sequence[1:])))
    check(sequence[0][3]<=row['start'])
    if row['change']=='after':
        check(sequence[-1][3]>=row['finish'])
        effective=sequence[0]
    else:
        effective=sequence[-1]
    check(effective[3]<=row['cut'] and effective[2]==target)
    check(row['own']==effective[1])
    other = [i for i in trail if i[0]==3-task and i[3]<=row['cut']]
    check(row['peer']==(None if close else other[-1][1]))
    check(other[-1][2]==(target if shared else 3-target))
    cancelled = other[-1][1] if close else None
    opened = [x for x in trail if x[1]!=cancelled]
    check(len(set(i[1] for i in trail))==len(trail))
    check(len(row['seats'])==len(opened))
    for (j,rev,d,at),(s,k,r,stamp) in zip(opened,row['seats'],strict=True):
        check((j,rev,d)==(k,r,s) and at<=stamp)
        check(stamp<=row['cut'] or at>=row['finish'])
    own,peer,late = map(decode,(row['items'],row['slots'],row['late']))
    check(len(late)==int(mode in ('late','peer_late')))
    check(all(x.arrived>=row['finish'] for x in late))
    check(all(x.arrived<=row['cut'] for x in own+peer))
    def run(left,right):
        return observe(key(task),left,row['own'],key(3-task),right,row['peer'],
                       row['exclusive'],row['cut'])
    v=run(own,peer)
    check(tuple(row['answers'])==v)
    if mode=='late':
        own+=late
    if mode=='peer_late':
        peer+=late
    check(run(own,peer)==v)
    direct = [r[1:] for r in sequence if r[3]<=row['cut']]
    seats = [(rev,s,tick) for s,k,rev,tick in row['seats'] if k==3-task and tick<=row['cut']]
    if mode in ('missing','both_missing','shared_missing'):
        direct.pop()
    if mode in ('peer_missing','both_missing','own_false_peer_missing'):
        seats.pop()
    if mode=='peer_old':
        seats = seats[:1]
    for j,stream,truth,bad in (
            (task,own,direct,mode in ('own_false','both_false','own_false_peer_missing')),
            (3-task,peer,seats,mode in ('peer_false','both_false'))):
        check(len(stream)==len(truth))
        for i,(x,(rev,s,at)) in enumerate(zip(stream,truth,strict=True)):
            check((x.key,x.revision,x.second)==(key(j),rev,at//10**9))
            check(x[3]==(3-s if bad and i==len(stream)-1 else s))
            check(x.arrived>=at)
    ontime = row['cut'] < row['end'] < min(row['used'],row['start']+250_000_000)
    return target,ontime,v


def read():
    check(a.c.digest(t.DEST)==LOCK)
    raw = json.loads(zlib.decompress(b64decode(t.DEST.read_bytes().strip(),validate=True)))
    for name,pin in raw['pins'].items():
        check(a.c.digest((a.LAB if name.startswith('phase_') else HERE)/name)==pin)
    check(raw['corporate'] is raw['phase'] is None)
    return raw['runs']


def score():
    calls, matched, results = defaultdict(Counter),defaultdict(Counter),{}
    durations = []
    for row in read():
        q,ontime,answers = verify(row)
        mode,change = row['mode'],row['change']
        durations.append(row['end']-row['cut'])
        item = tuple(row['case']),mode,change
        check(item not in results)
        results[item] = q,ontime,answers
        for arm,v in zip(ARMS,answers,strict=True):
            for name in ('all',change,'closed' if row['case'][2] else 'active'):
                calls[f'{mode}/{name}/{arm}'].update(n=1, correct=int(v==q),
                    timely=int(v==q and ontime),unknown=int(not v),wrong=int(v and v!=q))
    cases = list(product((1,2),(1,2),(False,True),(False,True),(-1,1),range(2)))
    check(len(results)==len(cases)*len(t.MODES)*len(CHANGES)==3584)
    for case in cases:
        for mode in t.MODES:
            a1,x,l=results[case,mode,'before']
            a2,y,r=results[case,mode,'after']
            check(a1!=a2 and results[case,mode,'return'][0]==results[case,mode,'unchanged'][0]==a2)
            for name,u,v in zip(ARMS,l,r,strict=True):
                for part in ('all','closed' if case[2] else 'active'):
                    matched[f'{mode}/{part}/{name}'].update(n=1,correct=int((u,v)==(a1,a2)),
                        timely=int(x and y and (u,v)==(a1,a2)), same=int(u==v))
    for c in calls.values():
        check(c['correct']+c['unknown']+c['wrong']==c['n'])
        c['passes']=bool(5*c['timely']>=4*c['n'] and 20*c['wrong']<=c['n'])
    durations.sort()
    return dict(calls=calls,pairs=matched,observations=len(durations),
                middle_ns=durations[1791:1793],maximum_ns=durations[-1],
                program=a.c.digest(Path(__file__)),seal=LOCK,corporate=None,phase=None)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(DEST,score(),len(sys.argv)==2))
