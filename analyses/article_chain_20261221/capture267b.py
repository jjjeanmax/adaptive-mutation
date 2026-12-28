"""Capture without importing the reference reader, preserving 266 for comparison."""
from base64 import b64encode,b64decode
import json
from pathlib import Path
import sys
import zlib
from unittest.mock import patch

import capture265r as old
from capture265r import HERE, a, base, check, verify_or_write, format262, CompletionModel
import capture266 as previous
from phase_request_read_continuity import ReadContinuity, Prediction, DISPUTED, SURVEY

DEST = HERE/'forecasts267b.json'
ARMS = Prediction._fields[:-1]
FROZEN = 'ae64d53d9f4c5429b1c7643b3d95ebfd42c6f0e5c434593ddcdd31adfd6501bb'


def pins():
    check(a.c.digest(previous.DEST)==FROZEN)
    names = (Path(__file__),HERE/'PLAN267.md',previous.DEST,Path(previous.__file__),
             a.LAB/'phase_request_read_continuity.py')
    return previous.pins() | {f.name:a.c.digest(f) for f in names}


def unpack(entry):
    payload,n,digest = entry
    data = zlib.decompress(b64decode(payload,validate=True))
    check(a.pin(data)==digest and len(data)==5*n)
    rows = [Prediction(*r) for r in zip(*[iter(data)]*5,strict=True)]
    for v in rows:
        mask = v.baseline
        check(1<=mask<=63 and v.support in (0,1,3))
        check(not v.support or mask==DISPUTED)
        check(v.bounded==(SURVEY if v.support&2 else mask))
        check(v.sliding==(SURVEY if v.support else mask))
        check(v.forced_control==(SURVEY if mask==DISPUTED else mask))
    return rows


def pack(stream,control):
    rows = list(stream)
    check(all(x.baseline==y.possible for x,y in zip(rows,previous.unpack(control),strict=True)))
    raw = bytes(x for row in rows for x in row)
    entry = [b64encode(zlib.compress(raw,9)).decode('ascii'),len(rows),a.pin(raw)]
    check(unpack(entry)==rows)
    return entry


def capture(root):
    stamp = pins()
    tree = CompletionModel(json.loads(old.p.f.MODEL.read_bytes()))
    rules = format262.table()
    saved = json.loads(previous.DEST.read_bytes())
    check(saved['pins']==previous.pins())
    runs = json.loads(old.SOURCE.read_bytes())['runs']
    normal,records = {},{}
    # Reuse the frozen adapters unchanged, including serial release of outcomes.
    with patch.object(old,'RoutineChain',ReadContinuity):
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
