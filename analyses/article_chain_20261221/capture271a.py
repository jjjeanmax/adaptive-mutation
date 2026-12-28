"""Fit only on r05. Freeze arrival estimates before opening evaluation references."""
from base64 import b64encode,b64decode
from bisect import bisect_right
from collections import Counter
from functools import partial
from pathlib import Path
import json
import sys
import zlib
from unittest.mock import patch

import capture267b as previous
import fit222
from capture267b import old, pins as earlier, a, HERE, base, check, verify_or_write
from phase_request_handler_history import CATALOG, OPEN
from phase_request_transition_risk import Lifetimes, TransitionRisk, Estimate

DEST = HERE/'forecasts271a.json'
LOCK = '445c2087911a249cdebd46f4f9a93713ce6b3834dce543a1ea03049741b730e2'
ARMS = Estimate._fields


def pins():
    check(a.c.digest(previous.DEST)==LOCK)
    paths = (Path(__file__),Path(fit222.__file__),HERE/'PLAN271.md',previous.DEST,
             a.LAB/'phase_request_transition_risk.py',Path(a.ARCH.p.__file__))
    return earlier() | {f.name:a.c.digest(f) for f in paths}


def episodes(record,counts):
    targets = a.ARCH.p.targets(record)
    starts = [round(row['time_s']*10**9) for row in record['truth']]
    end = round(record['observation_end_s']*10**9)
    last = {}
    seen = set()
    for at,j,data,status in fit222.timed(record):
        if j is None:
            continue
        lane,q = targets[j]
        if lane is None:
            last.clear()
            continue
        method,service,kind = data
        older = last.get(lane)
        last[lane] = (at,kind,service,status)
        if not (older and 0<at-older[0]<=250_000_000 and older[2]==service):
            continue
        if kind==OPEN and status==200 and older[1]==OPEN and older[-1]==401:
            last[lane] = (at,OPEN,service,'reopened')
        if not (kind==CATALOG and older[-1]=='reopened'):
            continue
        counts['first'] += 1
        if not lane or q!=3:
            counts['not_q3'] += 1
            continue
        idx = bisect_right(starts,at)
        check(idx and record['truth'][idx-1]['state']==3)
        if idx==len(starts) or starts[idx]>=end:
            counts['censored'] += 1
            continue
        if idx in seen:
            counts['repeated'] += 1
            continue
        seen.add(idx)
        counts['accepted'] += 1
        yield starts[idx]-older[0]


def fit(folder):
    counts,models={},[]
    for name in ('train','validation'):
        rows = a.source(folder,name)
        check(len(rows)==36)
        counts[name] = Counter()
        models.append(Lifetimes(t for row in rows for t in episodes(row,counts[name])))
    return tuple(models), counts


def unpack(item,control):
    encoded,n,digest = item
    data = zlib.decompress(b64decode(encoded,validate=True))
    check(a.pin(data)==digest and len(data)==n*len(ARMS))
    rows = [Estimate(*r) for r in zip(*[iter(data)]*len(ARMS),strict=True)]
    for current,prev in zip(rows,previous.unpack(control),strict=True):
        check((current.baseline,current.sliding)==(prev.baseline,prev.sliding))
        check(all(value in current[:2] for value in current[2:]))
        check(current.risk==current.baseline or current.risk==current.empirical)
        check(current.margin==current.baseline or current.margin==current.risk)
    return rows


def pack(stream,control):
    rows = list(stream)
    data = bytes(x for row in rows for x in row)
    entry = (b64encode(zlib.compress(data,9)).decode('ascii'),len(rows),a.pin(data))
    check(unpack(entry,control)==rows)
    return entry


def capture(folder,root):
    stamp = pins()
    models,counts = fit(folder)
    observer = partial(TransitionRisk,tables=models)
    saved = json.loads(previous.DEST.read_bytes())
    check(saved['pins']==earlier())
    tree = previous.CompletionModel(json.loads(old.p.f.MODEL.read_bytes()))
    rules = previous.format262.table()
    sets = json.loads(old.SOURCE.read_bytes())['runs']
    normal,records = {},{}
    with patch.object(old,'RoutineChain',observer):
        for cause in old.CAUSES:
            for step in old.STEPS:
                tag = f'{cause}/{step}'
                normal[tag] = pack(old.ordinary(sets,step,cause,tree,rules),saved['normal'].pop(tag))
        for i,rec in enumerate(a.ARCH.m.source(root)):
            for mode in base.MODES:
                key = f'{i}/{mode}'
                records[key] = pack(old.replay(rec,i,mode,tree,rules),saved['records'].pop(key))
    check(not saved['records'] and not saved['normal'] and pins()==stamp)
    return dict(pins=stamp,arms=ARMS,records=records,normal=normal,counts=counts,
                tables=[m.ages for m in models],delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(DEST,capture(*map(Path,sys.argv[1:3])),len(sys.argv)==4))
