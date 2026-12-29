"""Deidentify a stream before inference. No class fields in transmitted records."""
from bisect import bisect_right
from hashlib import sha256
import json
from pathlib import Path
import random
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path[:0] = [str(HERE), str(LAB)]
import clock132
from ownership108 import runs, ARCHIVES
from phase_lane_links import DELAY, STEP, DUE, MS, Lanes, check

MODES = ('clean','loss','burst','both')
NAMES = ('returns','links')
SCALE = 1_000_000_000
MODEL = HERE/'weights306.json'


def sha(path):
    return sha256(path.read_bytes()).hexdigest()


def save(path, data):
    text = json.dumps(data, sort_keys=True, separators=(',',':'))+'\n'
    if path.exists():
        check(path.read_bytes()==text.encode('ascii'))
    else:
        with path.open('xb') as f:
            f.write(text.encode('ascii'))


def records(root, part):
    if part in ('r04','r06'):
        return clock132.read(root,part)
    all_rows = runs(root,'r05')
    split = {p:{r['family'] for r in all_rows if r['split']==p}
             for p in ('train','validation','test')}
    check(len(set.union(*split.values()))==54 and all(len(g)==18 for g in split.values()))
    out = [r for r in all_rows if r['split']==part]
    check(len(out)==36)
    return out


def packets(r, mode, burst, client_seed, reverse=False):
    """The sender assigns private indices on first use; a permutation is immaterial."""
    check(mode in MODES)
    last = round(r['observation_end_s']*SCALE)
    grid = list(range(4*STEP,last+1,STEP))
    server = [[] for _ in grid]
    lanes = [[[],[]] for _ in grid]
    objects, slots = {}, {}
    for i,e in enumerate(sorted(r['events'], key=lambda e:e['received_s'])):
        if e['source']!='http' or (mode=='loss' and i%10==9):
            continue
        if mode in ('burst','both') and (i+burst)%50<5:
            continue
        t = round(e['received_s']*SCALE)
        j = bisect_right(grid,t)
        if j==len(grid):
            continue
        obj = objects.setdefault((e['target'],e['path']),len(objects))
        m = {'GET':0,'POST':1}.get(e['method'],2)
        server[j].append([t,e['status'],m,obj])
    for i,e in enumerate(sorted(r['clients'],key=lambda x:x['time_s'])):
        t = round(e['time_s']*SCALE)
        j = bisect_right(grid,t+DELAY)
        if j==len(grid) or (mode=='both' and (i+client_seed)%10==0):
            continue
        slot = slots.setdefault(e['actor'],len(slots)) ^ int(reverse)
        lanes[j][slot].append([t,e['status']])
    check(1<=len(slots)<=2)
    return list(zip(grid,server,lanes,strict=True)),slots


def streams(rows, mode, reverse=False):
    burst = random.Random(90110)
    returns = random.Random(30601)
    for r in rows:
        yield packets(r,mode,burst.randrange(50),returns.randrange(10),reverse)
