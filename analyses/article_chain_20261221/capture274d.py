"""Passive replay of confirmed opening histories with side-by-side controls."""
from base64 import b64encode,b64decode
from pathlib import Path
import json
import sys
import zlib
from unittest.mock import patch

import capture274 as c
import capture274c as prev
from capture274 import HERE,a,base,check,verify_or_write,model
from phase_request_opening_cycle import StartedPair,ResultSet as Prediction
from functools import partial

DEST=HERE/'forecasts274d.json'
LOCK='f6ed7251fcdee276a95efcdcfd2c179538bec7939a7ede5dac1279f3fccb9647'
NAMES=Prediction._fields[:-1]


def pins():
    check(a.c.digest(prev.DEST)==LOCK)
    paths=(Path(__file__),prev.DEST,HERE/'PLAN274D.md',HERE/'control274d.py',
           a.LAB/'phase_request_opening_cycle.py')
    return prev.pins()|{f.name:a.c.digest(f) for f in paths}


def unpack(entry,reference):
    b,n,digest=entry
    raw=zlib.decompress(b64decode(b,validate=True))
    check(a.pin(raw)==digest and len(raw)==n*len(Prediction._fields))
    rows=[Prediction(*x) for x in zip(*[iter(raw)]*len(Prediction._fields),strict=True)]
    buf,size,h=reference
    ctrl=zlib.decompress(b64decode(buf,validate=True))
    check(a.pin(ctrl)==h and n==size and len(ctrl)==size*len(prev.Prediction._fields))
    for v,y in zip(rows,zip(*[iter(ctrl)]*len(prev.Prediction._fields),strict=True),strict=True):
        check(v.original==y[0] and v.prior==y[3] and 0<=v.evidence<16)
        check(all(x in (v.original,v.original|1) for x in v[1:-1]))
        check(v.no_start==v.original and v.known|v.first_cycle==v.known and v.known|v.any_retry==v.known)
    return rows


def capture(root):
    stamp=pins()
    setup=model()
    control=json.loads(prev.DEST.read_bytes())
    check(control['pins']==prev.pins())
    runs={}
    with patch.object(c,'PairedHistory',partial(StartedPair,start_verified=True)):
        for i,rec in enumerate(a.ARCH.m.source(root)):
            for case in base.MODES:
                key=f'{i}/{case}'
                answers=list(c.replay(rec,i,case,setup))
                raw=bytes(x for y in answers for x in y)
                runs[key]=(b64encode(zlib.compress(raw,9)).decode('ascii'),len(answers),a.pin(raw))
                check(unpack(runs[key],control['records'].pop(key))==answers)
    check(not control['records'] and pins()==stamp)
    return dict(pins=stamp,arms=list(NAMES),records=runs,corporate=None,delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
