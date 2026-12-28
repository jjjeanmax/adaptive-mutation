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

import capture271a as s
import capture267b as previous
import fit222
from capture267b import old, pins as earlier, a, HERE, base, check, verify_or_write
from phase_request_handler_history import CATALOG, OPEN
from phase_request_relative_risk import Ratios, RelativeRisk, Estimate, DEPTH, GAP

DEST = HERE/'forecasts272d.json'
LOCK = '445c2087911a249cdebd46f4f9a93713ce6b3834dce543a1ea03049741b730e2'
ARMS = Estimate._fields[:-1]
WIDTH = len(Estimate._fields)


def pins():
    check(a.c.digest(previous.DEST)==LOCK)
    check(a.c.digest(s.DEST)=='e88c4c98afe9a9e58c4f3d5396cc287a94545f37cb95d05454cc84e9ffb4be9b')
    paths = (Path(__file__),Path(s.__file__),s.DEST,Path(fit222.__file__),HERE/'PLAN272D.md',previous.DEST,
             a.LAB/'phase_request_relative_risk.py',Path(a.ARCH.p.__file__))
    return s.pins() | {f.name:a.c.digest(f) for f in paths}


def segments(record,counts):
    # Older training archives do not include registration receipts. Use only
    # their reference lane to measure durations, never to assign a test lane.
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
        older = last.pop(lane,None)
        if older and (not 0<at-older[1]<=GAP or older[2]!=service):
            older = None
        if method=='POST' and kind==OPEN and status==401:
            if older and older[4] is None:
                last[lane] = (older[0],at,service,older[3]+1,None,None)
            else:
                last[lane] = (at,at,service,1,None,None)
            continue
        if older is None:
            continue
        start,_,_,n,opened,segment = older
        if opened is None:
            if method=='POST' and kind==OPEN and status==200 and 3<=n<DEPTH:
                last[lane] = (start,at,service,n,at,None)
            continue
        if method!='GET' or kind!=CATALOG:
            continue
        age = at-opened
        if segment is None:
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
            segment = (starts[idx]-opened,opened-start,[])
            yield segment
        t,d,ages = segment
        if n+2+len(ages)>DEPTH:
            counts['depth'] += 1
            continue
        ages.append(age)
        if age<t and status is not None and 200<=status<300:
            last[lane] = (start,at,service,n,opened,segment)


def fit(folder):
    counts,models={},[]
    for name in ('train','validation'):
        rows = a.source(folder,name)
        check(len(rows)==36)
        counts[name] = Counter()
        models.append([(t,d) for row in rows for t,d,_ in segments(row,counts[name])])
    return models,counts


def unpack(item,control):
    encoded,n,digest = item
    data = zlib.decompress(b64decode(encoded,validate=True))
    check(a.pin(data)==digest and len(data)==n*WIDTH)
    rows = [Estimate(*r) for r in zip(*[iter(data)]*WIDTH,strict=True)]
    for current,prev in zip(rows,previous.unpack(control),strict=True):
        check(current.baseline==prev.baseline and current.available in (0,1))
        check(all(value in (prev.baseline,prev.sliding) for value in current[:-1]))
        check(not current.available or prev.support)
        check(current.available or current.scaled==current.shorter==current.longer==current.baseline)
        check(current.both==(current.risk if current.risk==current.scaled else current.baseline))
        check(current.either==(current.risk if current.risk!=current.baseline else current.scaled))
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
    absolute,_ = s.fit(folder)
    observer = partial(RelativeRisk,tables=absolute,relative=tuple(map(Ratios,models)))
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
                tables=models,delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(DEST,capture(*map(Path,sys.argv[1:3])),len(sys.argv)==4))
