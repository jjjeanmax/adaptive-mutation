"""Capture without importing the reference reader, preserving 265R for comparison."""
from base64 import b64encode,b64decode
import json
from pathlib import Path
import sys
import zlib
from unittest.mock import patch

import capture265r as old
from capture265r import HERE, a, base, check, verify_or_write, format262, CompletionModel
from phase_request_opening_series import OpeningSeries, Reading

DEST = HERE/'forecasts266.json'
ARMS = Reading._fields[:-1]
FROZEN = '7a6ca3adedf810a8331781f148927bb7430536148b771f390f2beb3f7521e546'


def pins():
    check(a.c.digest(old.DEST)==FROZEN)
    names = (Path(__file__),HERE/'PLAN266.md',old.DEST,Path(old.__file__),
             a.LAB/'phase_request_opening_series.py')
    return old.pins() | {f.name:a.c.digest(f) for f in names}


def unpack(entry):
    payload,n,digest = entry
    data = zlib.decompress(b64decode(payload,validate=True))
    check(a.pin(data)==digest and len(data)==5*n)
    rows = [Reading(*r) for r in zip(*[iter(data)]*5,strict=True)]
    for v in rows:
        mask = v.baseline
        check(1<=mask<=63 and v.support in (0,1,3))
        check(v.possible==mask|bool(v.support) and v.received==mask|bool(v.support&2))
        check(v.forced_control==(1 if v.support else mask))
    return rows


def pack(stream,control):
    rows = list(stream)
    check(all(x.baseline==y.bounded for x,y in zip(rows,old.unpack(control),strict=True)))
    raw = bytes(x for row in rows for x in row)
    entry = [b64encode(zlib.compress(raw,9)).decode('ascii'),len(rows),a.pin(raw)]
    check(unpack(entry)==rows)
    return entry


def capture(root):
    stamp = pins()
    tree = CompletionModel(json.loads(old.p.f.MODEL.read_bytes()))
    rules = format262.table()
    saved = json.loads(old.DEST.read_bytes())
    check(saved['pins']==old.pins())
    runs = json.loads(old.SOURCE.read_bytes())['runs']
    normal,records = {},{}
    # Reuse the frozen adapters unchanged, including serial release of outcomes.
    with patch.object(old,'RoutineChain',OpeningSeries):
        for cause in old.CAUSES:
            for step in old.STEPS:
                key = f'{cause}/{step}'
                normal[key] = pack(old.ordinary(runs,step,cause,tree,rules),saved['normal'].pop(key))
        for i,rec in enumerate(a.ARCH.m.source(root)):
            for mode in base.MODES:
                key = f'{i}/{mode}'
                records[key] = pack(old.replay(rec,i,mode,tree,rules),saved['records'].pop(key))
    check(not saved['records'] and not saved['normal'] and pins()==stamp)
    return dict(pins=stamp,arms=list(ARMS),records=records,normal=normal,
                corporate=None,delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
