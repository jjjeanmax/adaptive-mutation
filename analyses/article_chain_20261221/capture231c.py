"""Store unique continuation and comparison phase masks before scoring."""
from base64 import b64encode,b64decode
from pathlib import Path
import json
import sys
import zlib

import capture231 as prior
from capture231 import HERE,a,h,MODEL,check,timed,verify_or_write,MODES,RULES
from phase_request_unique_continuation import UniqueContinuation,NAMES

SEAL = HERE/'forecasts231c.json'
PREV = 'f0102881d106c6cdb54e8d55f84379c6548bd1569b6a7abc1bea91b7cedb5776'
CONTROL = '03b50b013f3fc709d742062da6fd1358e32e24420355fd9ee417db5946917344'
WIDTH = len(NAMES)+1


def pins():
    paths = (Path(__file__), HERE/'PLAN231C.md', HERE/'capture231.py',
             a.LAB/'phase_request_unique_continuation.py')
    return dict(base=prior.pins(),added={p.name:a.c.digest(p) for p in paths})


def replay(stream, events, i, mode, model, flip, rules):
    loss = iter(a.ARCH.m.losses(sum(e[1] is not None for e in stream),
                                mode.removeprefix('both_'),i))
    tracker = UniqueContinuation(model,rules)
    raw = bytearray()
    for at,j,item,status in stream:
        if j is None:
            tracker.returned(at,item^flip,status)
        else:
            method,service,kind = item
            start = round(events[j]['occurred_s']*1e9)
            missing = next(loss)
            *masks,slot = tracker.begin(at,start,method,service,0 if missing else kind)
            raw.extend(masks)
            raw.append(3-slot if flip and slot else slot)
            tracker.close(None if missing else status,not missing and events[j]['path']=='/relay')
    check(len(raw)==WIDTH*sum(e[1] is not None for e in stream))
    return bytes(raw),tracker.reason,tracker.peak


def decode(stored):
    encoded,n,digest,reason,peak = stored
    raw = zlib.decompress(b64decode(encoded,validate=True))
    check(a.pin(raw)==digest and len(raw)==WIDTH*n)
    rows = list(zip(*[iter(raw)]*WIDTH,strict=True))
    check(all(0<=row[-1]<=2 and all(0<x<64 for x in row[:-1]) for row in rows))
    return rows


def capture(folder):
    spec = json.loads(MODEL.read_bytes())
    stamp = pins()
    rules = json.loads(RULES.read_bytes())
    check(verify_or_write(RULES,rules,False)==prior.LOCK)
    previous = json.loads(prior.SEAL.read_bytes())
    check(verify_or_write(prior.SEAL,previous,False)==PREV and previous['pins']==prior.pins())
    controls = json.loads(h.base.SEAL.read_bytes())
    check(verify_or_write(h.base.SEAL,controls,False)==CONTROL and controls['pins']==h.base.pins())
    records = {}
    for part in a.PARTS:
        totals = dict.fromkeys(MODES,0)
        for i,rec in enumerate(a.source(folder,part)):
            stream = list(timed(rec))
            for mode in MODES:
                raw,reason,peak = replay(stream,rec['events'],i,mode,spec,0,rules['rows'])
                flipped = replay(stream,rec['events'],i,mode,spec,1,rules['rows'])
                check((raw,reason,peak)==flipped)
                n = len(raw)//WIDTH
                key = f'{part}/{i}/{mode}'
                old = previous['records'].pop(key)
                base = h.base.decode(controls['jobs'][key])
                check(old[3:]==[reason,peak])
                check(base[2::5]==raw[2::WIDTH] and base[3::5]==raw[5::WIDTH])
                check(all(x==r[0] and y in (x,r[-1]) for x,y,r in
                          zip(raw[0::WIDTH],raw[1::WIDTH],prior.decode(old),strict=True)))
                records[key] = [b64encode(zlib.compress(raw,9)).decode('ascii'),
                                n,a.pin(raw),reason,peak]
                totals[mode] += n
        check(totals==dict.fromkeys(MODES,a.N[part]))
        print(part,totals,flush=True)
    check(pins()==stamp and not previous['records'])
    return dict(pins=stamp,records=records,names=[*NAMES,'slot'],modes=list(MODES))


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(SEAL,capture(Path(sys.argv[1])),len(sys.argv)==3))
