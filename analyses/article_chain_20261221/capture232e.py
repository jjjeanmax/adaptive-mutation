"""Blind conditional columns for all calls, including both unresolved choices."""
from base64 import b64encode,b64decode
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import json
import sys
import zlib

import capture232 as prev
from capture232 import HERE,a,check,MODES,verify_or_write,timed,models
from phase_request_conditional_access import ConditionalAccess,Branches

SEAL = HERE/'forecasts232e.json'
PREV = '60d05acdf8ef864e05c07497139de7b0aaea66a4b2d97e85e771a8db1d56af12'


def pins():
    paths = (Path(__file__),HERE/'PLAN232E.md',a.LAB/'phase_request_conditional_access.py',
             a.LAB/'phase_request_consumer232c.py',a.LAB/'phase_task_completion.py')
    return dict(control=prev.pins(),added={p.name:a.c.digest(p) for p in paths},forecasts=PREV)


def prepared(stream,i,mode,spec):
    n = sum(e[1] is not None for e in stream)
    losses = iter(a.ARCH.m.losses(n,mode.removeprefix('both_'),i))
    tracker = ConditionalAccess(*spec)
    raw = bytearray()
    for at,j,item,status in stream:
        if j is None:
            check(tracker.returned(at,item,status))
        else:
            method,service,kind = item
            lost = next(losses)
            raw.extend(tracker.prepare(at,method,service,
                       0 if lost and mode.startswith('both_') else kind))
            check(tracker.closed(None if lost else status))
    check(tracker.tracker.reason is None and len(raw)==3*n)
    return bytes(raw)


def decode(record):
    encoded,n,digest = record
    raw = zlib.decompress(b64decode(encoded,validate=True))
    check(a.pin(raw)==digest and len(raw)==3*n)
    out = [Branches(*p) for p in zip(*[iter(raw)]*3,strict=True)]
    check(all(0<x<=63 and y<=63 and z<=63 and (y or z) for x,y,z in out))
    return out


def init_worker():
    global SPEC
    SPEC = models()


def run(job):
    i,stream = job
    return [prepared(stream,i,mode,SPEC) for mode in MODES]


def capture(folder):
    stamp = pins()
    previous = json.loads(prev.SEAL.read_bytes())
    check(verify_or_write(prev.SEAL,previous,False)==PREV and previous['pins']==prev.pins())
    records = {}
    with ProcessPoolExecutor(max_workers=5,initializer=init_worker) as pool:
        for part in a.PARTS:
            totals = dict.fromkeys(MODES,0)
            # Strip original event IDs on the consumer side of the iterator.
            jobs = ((i,[(t,None if j is None else 0,item,st) for t,j,item,st in timed(rec)])
                    for i,rec in enumerate(a.source(folder,part)))
            for i,columns in enumerate(pool.map(run,jobs)):
                for mode,raw in zip(MODES,columns,strict=True):
                    n = len(raw)//3
                    key = f'{part}/{i}/{mode}'
                    rows = prev.decode(previous['records'].pop(key))
                    check(bytes(row[2] for row in rows)==raw[0::3])
                    records[key] = [b64encode(zlib.compress(raw,9)).decode('ascii'),n,a.pin(raw)]
                    totals[mode] += n
            check(totals==dict.fromkeys(MODES,a.N[part]))
            print(part,totals,flush=True)
    check(pins()==stamp and not previous['records'])
    return dict(pins=stamp,records=records,modes=list(MODES))


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(SEAL,capture(Path(sys.argv[1])),len(sys.argv)==3))
