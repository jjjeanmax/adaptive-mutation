"""Prefix generator and separate, retrospective ownership reference."""
from bisect import bisect_right
from decimal import Decimal
from pathlib import Path
import random
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import inputs306 as p
from inputs306 import HERE, LAB, STEP, DUE, MS, DELAY, MODES, check, sha, save, records
from phase_lane_context import Context
from ownership108 import ACTORS
from score306 import v, UNIT

STEPS = 4*STEP
BUFFER = 10*MS
FIX = 8564
N = dict(r04=(72,357), r06=(216,477), test=(36,477))


def packets(r,mode,burst,seed):
    check(mode in MODES)
    grid = list(range(STEPS, round(r['observation_end_s']*p.SCALE)+1, STEP))
    http = [[] for _ in grid]
    replies = [[[],[]] for _ in grid]
    services,refs,slots = {},{},{}
    for i,e in enumerate(sorted(r['events'],key=lambda x:x['received_s'])):
        if e['source']!='http' or (mode=='loss' and i%10==9):
            continue
        if mode in ('burst','both') and (i+burst)%50<5:
            continue
        stamp=round(e['received_s']*p.SCALE)
        j=bisect_right(grid,stamp)
        if j==len(grid):
            continue
        svc=services.setdefault(e['target'],len(services))
        obj=refs.setdefault((svc,e['path']),len(refs))
        method={'GET':0,'POST':1}.get(e['method'],2)
        http[j].append([stamp,e['status'],method,obj,svc,round(e['latency_ms']*MS)])
    for i,e in enumerate(sorted(r['clients'],key=lambda x:x['time_s'])):
        stamp=round(e['time_s']*p.SCALE)
        j=bisect_right(grid,stamp+DELAY)
        if j==len(grid) or (mode=='both' and (i+seed)%10==0):
            continue
        slot=slots.setdefault(e['actor'],len(slots))
        replies[j][slot].append([stamp,e['status']])
    check(1<=len(slots)<=2)
    return list(zip(grid,http,replies,strict=True)),slots


def streams(rows,mode):
    a,b=random.Random(90110),random.Random(30601)
    for r in rows:
        yield packets(r,mode,a.randrange(50),b.randrange(10))


def references(r):
    """For the trainer or isolated scorer. Neither this map nor times go on wire."""
    labels,ends,idx=v.truth(r)
    done={(c['actor'],v.clock(c['time_s'])):c for c in r['clients']}
    calls={}
    for i,(owner,phase) in labels.items():
        if owner is None:
            continue
        e=r['events'][i]
        actor=ACTORS[owner]
        c=done[actor,ends[i][1]]
        duration=Decimal(str(c['latency_ms']))*(10**6)
        start=round(Decimal(str(c['time_s']))*10**9-duration)
        check(c['status']==e['status'] and e['method'] in ('GET','POST'))
        calls[i]=(actor,phase if owner else 0,int(e['method']=='POST'),start)
    return calls,labels,idx
