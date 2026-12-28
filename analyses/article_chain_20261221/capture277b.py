"""Freeze conditional diagnostics for the known archives without r08b labels."""
from base64 import b64encode, b64decode
from bisect import bisect_right
from collections import Counter
from functools import partial
from pathlib import Path
import json
import sys
import zlib
from unittest.mock import patch

import capture271a as prior
from capture271a import a, old, base, check, HERE, verify_or_write, fit222, CATALOG, OPEN
from phase_request_censored_risk import CensoredRisk, Censored, Estimate

DEST = HERE/'forecasts277b.json'
PREVIOUS = 'e88c4c98afe9a9e58c4f3d5396cc287a94545f37cb95d05454cc84e9ffb4be9b'
ARMS = Estimate._fields


def pins():
    check(a.c.digest(prior.DEST)==PREVIOUS)
    files = (HERE/'PLAN277B.md', Path(__file__), prior.DEST, Path(prior.__file__),
             a.LAB/'phase_request_censored_risk.py',Path(old.__file__))
    return prior.pins() | {f.name:a.c.digest(f) for f in files}


def intervals(record):
    # A boundary exactly at observation_end is outside the observation window.
    targets = a.ARCH.p.targets(record)
    starts = [round(row['time_s']*10**9) for row in record['truth']]
    end = round(record['observation_end_s']*10**9)
    last = {}
    seen = set()
    for at,j,data,status in fit222.timed(record):
        if j is None:
            continue
        lane,phase = targets[j]
        if lane is None:
            last.clear()
            continue
        _,service,kind = data
        older = last.get(lane)
        last[lane] = (at,kind,service,status)
        if not (older and 0<at-older[0]<=250_000_000 and older[2]==service):
            continue
        if kind==OPEN and status==200 and older[1]==OPEN and older[-1]==401:
            last[lane] = (at,OPEN,service,'reopened')
        if not (kind==CATALOG and older[-1]=='reopened' and lane and phase==3):
            continue
        idx = bisect_right(starts,at)
        check(idx and record['truth'][idx-1]['state']==3 and at<end)
        if idx in seen:
            continue
        seen.add(idx)
        censored = idx==len(starts) or starts[idx]>=end
        yield censored,(end if censored else starts[idx])-older[0]


def fit(folder,known):
    cohorts = []
    for j,name in enumerate(('train','validation')):
        rows = a.source(folder,name)
        check(len(rows)==36)
        data = [v for row in rows for v in intervals(row)]
        table = Censored([t for c,t in data if not c],[t for c,t in data if c])
        check(list(table.ages)==known['tables'][j])
        check(len(table.censored)==known['counts'][name]['censored']==4+j)
        check(len(data)==known['counts'][name]['first']==47+j)
        cohorts.append(table)
    return tuple(cohorts)


def unpack(entry,reference,original):
    encoded,n,digest = entry
    data = zlib.decompress(b64decode(encoded,validate=True))
    check(a.pin(data)==digest and len(data)==n*len(ARMS))
    rows = [Estimate(*r) for r in zip(*[iter(data)]*len(ARMS),strict=True)]
    for x,y in zip(rows,prior.unpack(reference,original),strict=True):
        check(x[:3]==y[:3] and x.baseline==x.retained)
        check(all(value in x[:2] for value in x))
        check(x.optimistic==x.sliding or x.conservative==x.complete_only==x.baseline)
    return rows


def pack(stream,reference,original):
    rows = list(stream)
    raw = bytes(x for row in rows for x in row)
    entry = [b64encode(zlib.compress(raw,9)).decode('ascii'),len(rows),a.pin(raw)]
    check(unpack(entry,reference,original)==rows)
    return entry


def controls():
    ref = json.loads(prior.DEST.read_bytes())
    original = json.loads(prior.previous.DEST.read_bytes())
    check(ref['pins']==prior.pins() and original['pins']==prior.previous.pins())
    return ref,original


def capture(folder,root):
    stamp = pins()
    reference,original = controls()
    cohorts = fit(folder,reference)
    observer = partial(CensoredRisk,cohorts=cohorts)
    tree = prior.previous.CompletionModel(json.loads(old.p.f.MODEL.read_bytes()))
    rules = prior.previous.format262.table()
    sets = json.loads(old.SOURCE.read_bytes())['runs']
    normal,records = {},{}
    def freeze(group,key,stream):
        return pack(stream,reference[group].pop(key),original[group].pop(key))
    with patch.object(old,'RoutineChain',observer):
        for cause in old.CAUSES:
            for step in old.STEPS:
                key = f'{cause}/{step}'
                normal[key] = freeze('normal',key,old.ordinary(sets,step,cause,tree,rules))
        for i,rec in enumerate(a.ARCH.m.source(root)):
            for mode in base.MODES:
                key = f'{i}/{mode}'
                records[key] = freeze('records',key,old.replay(rec,i,mode,tree,rules))
    check(all(not s[k] for s in (reference,original) for k in ('normal','records')))
    check(len(records)==12*49 and len(normal)==20 and pins()==stamp)
    return dict(pins=stamp,arms=list(ARMS),records=records,normal=normal,
                cohorts=[dict(complete=t.ages,censored=t.censored) for t in cohorts],
                independent_start=False,delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(DEST,capture(*map(Path,sys.argv[1:3])),len(sys.argv)==4))
