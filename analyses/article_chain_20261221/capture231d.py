"""Compare both refinements using only the two opaque return streams."""
from base64 import b64encode,b64decode
from pathlib import Path
import json
import sys
import zlib

import capture231c as prev
import score224d as frozen
from capture231c import HERE,a,h,MODEL,check,timed,verify_or_write,RULES
from phase_request_supported_continuation import SupportedContinuation, NAMES

SEAL = HERE/'forecasts231d.json'
PREV = 'fcb8dd1ed0b96205836dc28637768105c999f3980b5fdf6fbb83b40e1368033e'
MODES = h.base.MODES
WIDTH = len(NAMES)


def pins():
    paths = (Path(__file__), HERE/'PLAN231D.md', HERE/'capture231c.py',
             a.LAB/'phase_request_supported_continuation.py',
             a.LAB/'phase_request_set_refine.py',a.LAB/'phase_request_set_expansion.py',
             a.LAB/'phase_request_order_bands.py')
    return dict(base=prev.pins(),added={p.name:a.c.digest(p) for p in paths},
                band=frozen.c.LOCK,refinements=frozen.LOCK,previous=PREV)


def replay(stream, i, mode, model):
    loss = iter(a.ARCH.m.losses(sum(e[1] is not None for e in stream),
                                mode.removeprefix('both_'),i))
    tracker = SupportedContinuation(*model)
    raw = bytearray()
    for at,j,item,status in stream:
        if j is None:
            tracker.returned(at,item,status)
        else:
            method,service,kind = item
            missing = next(loss)
            raw.extend(tracker.compare_at(at,method,service,
                       0 if missing and mode.startswith('both_') else kind))
            tracker.closed(None if missing else status)
    check(len(raw)==WIDTH*sum(e[1] is not None for e in stream))
    check(tracker.tracker.reason is None)
    return bytes(raw)


def decode(stored):
    encoded,n,digest = stored
    raw = zlib.decompress(b64decode(encoded,validate=True))
    check(a.pin(raw)==digest and len(raw)==WIDTH*n)
    check(all(0<x<64 for x in raw))
    return list(zip(*[iter(raw)]*WIDTH,strict=True))


def capture(folder):
    stamp = pins()
    rules = json.loads(RULES.read_bytes())
    check(verify_or_write(RULES,rules,False)==prev.prior.LOCK)
    previous = json.loads(prev.SEAL.read_bytes())
    check(verify_or_write(prev.SEAL,previous,False)==PREV and previous['pins']==prev.pins())
    prior = json.loads(frozen.frozen.SEAL.read_bytes())
    check(verify_or_write(frozen.frozen.SEAL,prior,False)==frozen.LOCK)
    long = json.loads(frozen.c.MODEL.read_bytes())
    check(verify_or_write(frozen.c.MODEL,long,False)==frozen.c.LOCK)
    controls = json.loads(h.base.SEAL.read_bytes())
    check(verify_or_write(h.base.SEAL,controls,False)==prev.CONTROL)
    spec = (json.loads(MODEL.read_bytes()),long,prior['allowed'],rules['rows'])
    records = {}
    for part in a.PARTS:
        totals = dict.fromkeys(MODES,0)
        for i,rec in enumerate(a.source(folder,part)):
            stream = list(timed(rec))
            for mode in MODES:
                raw = replay(stream,i,mode,spec)
                n = len(raw)//WIDTH
                key = f'{part}/{i}/{mode}'
                old = frozen.s.sealed.decode(prior['jobs'].pop(key))
                base = h.base.decode(controls['jobs'].pop(key))
                check(base[2::5]==raw[0::WIDTH])
                check(bytes(row[2] for row in old)==raw[2::WIDTH])
                if mode in prev.MODES:
                    recent = prev.decode(previous['records'].pop(key))
                    check(bytes(row[3] for row in recent)==raw[1::WIDTH])
                records[key] = [b64encode(zlib.compress(raw,9)).decode('ascii'),n,a.pin(raw)]
                totals[mode] += n
        check(totals==dict.fromkeys(MODES,a.N[part]))
        print(part,totals,flush=True)
    check(pins()==stamp and not previous['records'] and not controls['jobs'])
    check(len(prior['jobs'])==24 and all(k.startswith('r08b/') for k in prior['jobs']))
    return dict(pins=stamp,records=records,names=list(NAMES),modes=list(MODES))


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(SEAL,capture(Path(sys.argv[1])),len(sys.argv)==3))
