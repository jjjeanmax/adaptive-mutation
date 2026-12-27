"""Preserve unlabelled outputs for all comparison arms before scoring."""
from base64 import b64encode,b64decode
from pathlib import Path
import json
import sys
import zlib

import capture230d as h
from capture230d import HERE, a, MODEL, check, timed, verify_or_write, MODES
from fit231 import RULES
from phase_request_competing_transfer import CompetingTransfer, NAMES

SEAL = HERE/'forecasts231.json'
LOCK = 'cb3ece8ed7fa6df19ba0f20ea7f0fd03b9c3aec181c526686125d12750f62fa3'
PREV = '16159843dcc860b315080e2020ff7f58b2ece55b89c9411dd2e2fb1a1adcddd0'


def pins():
    paths = (Path(__file__), HERE/'PLAN231.md', HERE/'fit231.py', RULES,
             a.LAB/'phase_request_competing_transfer.py')
    return dict(base=h.pins(),added={p.name:a.c.digest(p) for p in paths})


def replay(stream, events, i, mode, model, flip, rules):
    loss = iter(a.ARCH.m.losses(sum(e[1] is not None for e in stream),
                                mode.removeprefix('both_'),i))
    tracker = CompetingTransfer(model,rules)
    raw = bytearray()
    for at,j,item,status in stream:
        if j is None:
            tracker.returned(at,item^flip,status)
        else:
            method,service,kind = item
            start = round(events[j]['occurred_s']*1e9)
            missing = next(loss)
            raw.extend(tracker.begin(at,start,method,service,0 if missing else kind))
            tracker.close(None if missing else status,not missing and events[j]['path']=='/relay')
    check(len(raw)==len(NAMES)*sum(e[1] is not None for e in stream))
    return bytes(raw),tracker.reason,tracker.peak


def decode(stored):
    encoded,n,digest,reason,peak = stored
    raw = zlib.decompress(b64decode(encoded,validate=True))
    check(a.pin(raw)==digest and len(raw)==len(NAMES)*n)
    check(all(0<x<64 for x in raw))
    return list(zip(*[iter(raw)]*len(NAMES),strict=True))


def capture(folder):
    spec = json.loads(MODEL.read_bytes())
    stamp = pins()
    rules = json.loads(RULES.read_bytes())
    check(verify_or_write(RULES,rules,False)==LOCK)
    previous = json.loads(h.SEAL.read_bytes())
    check(verify_or_write(h.SEAL,previous,False)==PREV and previous['pins']==h.pins())
    records = {}
    for part in a.PARTS:
        totals = dict.fromkeys(MODES,0)
        for i,rec in enumerate(a.source(folder,part)):
            stream = list(timed(rec))
            for mode in MODES:
                raw,reason,peak = replay(stream,rec['events'],i,mode,spec,0,rules['rows'])
                flipped = replay(stream,rec['events'],i,mode,spec,1,rules['rows'])
                check((raw,reason,peak)==flipped)
                n = len(raw)//len(NAMES)
                key = f'{part}/{i}/{mode}'
                old = previous['records'].pop(key)
                check(old[3:]==[reason,peak])
                check(all(x==r[3] and y==(r[4] if r[4]==16 else r[3])
                          for x,y,r in zip(raw[0::len(NAMES)],raw[1::len(NAMES)],
                                            h.decode(old),strict=True)))
                records[key] = [b64encode(zlib.compress(raw,9)).decode('ascii'),
                                n,a.pin(raw),reason,peak]
                totals[mode] += n
        check(totals==dict.fromkeys(MODES,a.N[part]))
        print(part,totals,flush=True)
    check(pins()==stamp and not previous['records'])
    return dict(pins=stamp,records=records,names=list(NAMES),modes=list(MODES))


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(SEAL,capture(Path(sys.argv[1])),len(sys.argv)==3))
