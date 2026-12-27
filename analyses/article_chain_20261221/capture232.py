"""Seal passive predictions before any scoring with task or phase labels."""
from base64 import b64encode,b64decode
import json
from pathlib import Path
import sys
import zlib

import capture231d as prev
from capture231d import HERE,a,check,MODES,verify_or_write,timed,MODEL,RULES,frozen
from phase_request_prior_access import PriorAccess,NAMES

SEAL = HERE/'forecasts232.json'
PREV = 'cadeef1cc9e3d3819ad90c9b5f68f3205861ed3cda525d18b7f42412d424596b'
WIDTH = len(NAMES)


def pins():
    paths = (Path(__file__),HERE/'PLAN232.md',a.LAB/'phase_request_prior_access.py')
    return dict(control=prev.pins(),added={p.name:a.c.digest(p) for p in paths},
                forecasts=PREV)


def models():
    rules = json.loads(RULES.read_bytes())
    short = json.loads(MODEL.read_bytes())
    band = json.loads(frozen.c.MODEL.read_bytes())
    long = json.loads(frozen.frozen.SEAL.read_bytes())
    check(verify_or_write(RULES,rules,False)==prev.prev.prior.LOCK)
    check(verify_or_write(frozen.c.MODEL,band,False)==frozen.c.LOCK)
    check(verify_or_write(frozen.frozen.SEAL,long,False)==frozen.LOCK)
    return short,band,long['allowed'],rules['rows']


def replay(stream,i,mode,spec):
    n = sum(e[1] is not None for e in stream)
    losses = iter(a.ARCH.m.losses(n,mode.removeprefix('both_'),i))
    tracker = PriorAccess(*spec)
    raw = bytearray()
    for at,j,item,status in stream:
        if j is None:
            check(tracker.returned(at,item,status))
        else:
            method,service,kind = item
            lost = next(losses)
            raw.extend(tracker.compare_at(at,method,service,
                       0 if lost and mode.startswith('both_') else kind))
            check(tracker.closed(None if lost else status))
    check(tracker.tracker.reason is None and len(raw)==n*WIDTH)
    return bytes(raw)


def decode(record):
    encoded,n,digest = record
    raw = zlib.decompress(b64decode(encoded,validate=True))
    check(a.pin(raw)==digest and len(raw)==WIDTH*n)
    check(all(0<x<64 for x in raw))
    return list(zip(*[iter(raw)]*WIDTH,strict=True))


def capture(folder):
    stamp = pins()
    previous = json.loads(prev.SEAL.read_bytes())
    check(verify_or_write(prev.SEAL,previous,False)==PREV and previous['pins']==prev.pins())
    spec = models()
    records = {}
    for part in a.PARTS:
        totals = dict.fromkeys(MODES,0)
        for i,rec in enumerate(a.source(folder,part)):
            stream = list(timed(rec))
            for mode in MODES:
                raw = replay(stream,i,mode,spec)
                n = len(raw)//WIDTH
                key = f'{part}/{i}/{mode}'
                old = prev.decode(previous['records'].pop(key))
                check(bytes(row[0] for row in old)==raw[0::WIDTH])
                check(bytes(row[3] for row in old)==raw[1::WIDTH])
                records[key] = [b64encode(zlib.compress(raw,9)).decode('ascii'),n,a.pin(raw)]
                totals[mode] += n
        check(totals==dict.fromkeys(MODES,a.N[part]))
        print(part,totals,flush=True)
    check(pins()==stamp and not previous['records'])
    return dict(pins=stamp,records=records,names=list(NAMES),modes=list(MODES))


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(SEAL,capture(Path(sys.argv[1])),len(sys.argv)==3))
