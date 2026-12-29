"""Offline adapters. Emit only past dispatcher events and a type for the current query."""
from bisect import bisect_right
from collections import defaultdict
from pathlib import Path
import random
import sys
import json

sys.path.insert(0,str(Path(__file__).resolve().parent))
import inputs307 as x
from inputs307 import HERE, LAB, N, DUE, MS, STEP, UNIT, save, sha, check, records, v
from phase_lane_dispatch import Dispatch

MODES = ('clean','both','full_loss')
WEIGHTS = HERE/'trained308.json'


def adapter(row, offset):
    calls, labels, idx = x.references(row)
    slots = {}
    replies = defaultdict(list)
    for i,c in enumerate(sorted(row['clients'], key=lambda c:c['time_s'])):
        a = c['actor']
        slots.setdefault(a,len(slots))
        replies[a].append((v.clock(c['time_s']), (i+offset)%10 == 0))
    times = {a:[t for t,_ in seq] for a,seq in replies.items()}
    last = [-1,-1]
    result = []
    for k,(a,q,m,s) in sorted(calls.items(),key=lambda z:z[1][3]):
        e = row['events'][k]
        slot = slots[a]
        http = round(e['received_s']*10**9)
        j = bisect_right(times[a],v.clock(e['received_s']))
        stamp, hidden = replies[a][j]
        finish = round(stamp/UNIT)
        check(last[slot] < s < finish and http <= finish)
        last[slot] = finish
        result.append((s,slot,m,finish,e['status'],hidden,q,idx[k],http,k))
    return dict(calls=result, stop=round(row['observation_end_s']*10**9),
                slots=slots, profile=row.get('profile','all'),
                missing=len(labels)-len(calls), truth=row['truth'])


def corpus(root, part):
    offsets = random.Random(30601)
    return [adapter(row,offsets.randrange(10)) for row in records(root,part)]


def events(r, mode):
    check(mode in MODES)
    # Entries and ticks before returns with an equal stamp.
    entries = []
    for j,(s,slot,m,finish,status,hidden,*_) in enumerate(r['calls']):
        lost = mode!='clean' and hidden
        entries.append((s,1,slot,m,j,not (lost and mode=='full_loss')))
        if not lost:
            entries.append((finish,2,slot,m,s,status))
    for t in range(4*STEP, r['stop'], STEP):
        entries.extend((t,0,slot,-1,-1,False) for slot in (0,1))
    return sorted(entries)


def queries(r, mode, *, late=False):
    for t,kind,slot,m,start,extra in events(r,mode):
        if kind==2:
            yield (t,slot,2,m,start,extra), None
        elif kind==1:
            yield (t,slot,1,m,-1,int(extra and not late)), start
        else:
            yield (t,slot,0,-1,-1,0), None


def step(lanes, event):
    t,slot,kind,m,start,aux = event
    lane = lanes[slot]
    if kind==2:
        lane.observe(t,start,m,aux)
        return None
    f = lane.vector(t, m if kind else None)
    if kind and aux:
        lane.observe(t,t,m,-1)
    return f


def local(name):
    if name=='routine':
        for row in json.loads((HERE/'routine308.json').read_bytes())['rows']:
            yield row['calls'], row['delay_ms']
    else:
        for run in json.loads((HERE/f'real307{name}.json').read_bytes())['runs']:
            out = []
            for slot,line in enumerate(run['logs']):
                for e in line:
                    out.append(dict(start=e['sent'],finish=e['returned'],method=0,slot=slot,
                                    status=200,switch=False))
            yield sorted(out,key=lambda a:a['start']),None
