"""Passive replay of confirmed opening histories with side-by-side controls."""
from base64 import b64encode,b64decode
from pathlib import Path
import json
import sys
import zlib
from unittest.mock import patch

import capture274 as c
from capture274 import HERE,a,base,check,verify_or_write,model
from phase_request_opening_evidence import ConfirmedPair,Prediction

DEST=HERE/'forecasts274c.json'
LOCK='70f34e119db7c695a22f5ab74311223ec477d241921b7b36a258c499e0ce14ea'
NAMES=Prediction._fields[:-1]


def pins():
    check(a.c.digest(c.DEST)==LOCK)
    paths=(Path(__file__),c.DEST,HERE/'PLAN274C.md',HERE/'control274c.py',
           a.LAB/'phase_request_opening_evidence.py')
    return c.pins()|{f.name:a.c.digest(f) for f in paths}


def unpack(entry,reference):
    b,n,digest=entry
    raw=zlib.decompress(b64decode(b,validate=True))
    check(a.pin(raw)==digest and len(raw)==n*len(Prediction._fields))
    rows=[Prediction(*x) for x in zip(*[iter(raw)]*len(Prediction._fields),strict=True)]
    buf,size,h=reference
    ctrl=zlib.decompress(b64decode(buf,validate=True))
    check(a.pin(ctrl)==h and n==size and len(ctrl)==size*len(c.Answer._fields))
    for v,y in zip(rows,zip(*[iter(ctrl)]*len(c.Answer._fields),strict=True),strict=True):
        check(v.original==y[0] and v.prior==y[5] and 0<=v.evidence<16)
        check(all(x in (v.original,v.original|1) for x in v[1:-1]))
        check(v.confirmed==v.initial|v.retries and v.visible|v.confirmed==v.confirmed)
    return rows


def capture(root):
    stamp=pins()
    setup=model()
    control=json.loads(c.DEST.read_bytes())
    check(control['pins']==c.pins())
    runs={}
    with patch.object(c,'PairedHistory',ConfirmedPair):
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
