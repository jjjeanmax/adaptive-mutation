"""Record estimates for two serial clients before attaching task labels."""
from base64 import b64encode,b64decode
from pathlib import Path
import json
import sys
import zlib

import capture222 as base
from capture222 import HERE, a, MODEL, check, timed, verify_or_write
from phase_request_pending_transfer import PendingTransfers, NAMES

MODES = ('clean','both_bursts')
SEAL = HERE/'forecasts230d.json'


def pins():
    paths = (Path(__file__), HERE/'PLAN230D.md', MODEL, HERE/'capture221.py',
             HERE/'fit222.py', HERE/'prepare135.py', HERE/'measure138.py',
             *(a.LAB/f'phase_request_{name}.py' for name in
                ('pending_transfer','prior_transfer','relative_span','handler_history',
                 'two_lines','dispatch_tree','path_model','task_intake')))
    return {p.name:a.c.digest(p) for p in paths}


def replay(stream, events, i, mode, model, flip):
    loss = iter(a.ARCH.m.losses(sum(e[1] is not None for e in stream),
                                mode.removeprefix('both_'),i))
    tracker = PendingTransfers(model)
    raw = bytearray()
    for at, j, item, status in stream:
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
    records = {}
    for part in a.PARTS:
        totals = dict.fromkeys(MODES,0)
        for i,rec in enumerate(a.source(folder,part)):
            stream = list(timed(rec))
            for mode in MODES:
                raw,reason,peak = replay(stream,rec['events'],i,mode,spec,0)
                flipped = replay(stream,rec['events'],i,mode,spec,1)
                check((raw,reason,peak)==flipped)
                n = len(raw)//len(NAMES)
                records[f'{part}/{i}/{mode}'] = [
                    b64encode(zlib.compress(raw,9)).decode('ascii'),n,a.pin(raw),reason,peak]
                totals[mode] += n
        check(totals==dict.fromkeys(MODES,a.N[part]))
        print(part,totals,flush=True)
    check(pins()==stamp)
    return dict(pins=stamp,records=records,names=list(NAMES),modes=list(MODES))


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(SEAL,capture(Path(sys.argv[1])),len(sys.argv)==3))
