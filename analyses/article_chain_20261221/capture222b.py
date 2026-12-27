"""Mask semantic differences in a second estimate of the same operations."""
from pathlib import Path
import json
import sys

import capture222 as h
from capture222 import HERE, a, check, timed, HandlerPhase, verify_or_write
from fit222b import MODEL, collapsed

SEAL = HERE/'sealed222b.json'
METHODS = ('masked_fixed','masked_common','masked_separate')


def pins():
    paths = (Path(__file__),HERE/'PLAN222B.md',HERE/'fit222b.py',MODEL,h.SEAL)
    return {f.name:a.c.digest(f) for f in paths}


def freeze(folder):
    main = json.loads(h.SEAL.read_bytes())
    check(main['pins']==h.pins())
    pred = HandlerPhase(json.loads(MODEL.read_bytes()))
    stamp = pins()
    jobs = {}
    for part in a.PARTS:
        for i,rec in enumerate(a.source(folder,part)):
            events = collapsed(timed(rec))
            for mode in h.MODES:
                key = f'{part}/{i}/{mode}'
                base = h.decode(main['jobs'].pop(key))
                # h.forecasts takes only byte 2 of each 4-byte baseline.
                placeholder = bytes(len(base)//5*4)
                raw = h.forecasts(events,i,mode,placeholder,pred)
                check(raw[1::5]==bytes([a.ALL])*(len(base)//5))
                jobs[key] = h.encode(raw)
        print(part,flush=True)
    check(not main['jobs'] and stamp==pins())
    return dict(pins=stamp,jobs=jobs,columns=['padding','unused',*METHODS])


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = freeze(Path(sys.argv[1]))
    print(verify_or_write(SEAL,result,len(sys.argv)==3))
