"""Only earlier outcomes and the requested class enter the defensive estimate."""
from base64 import b64encode, b64decode
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

from fit222 import a, HERE, check, timed, MODES, MODEL, examples, verify_or_write
from phase_request_handler_history import HandlerPhase, HandlerHistory

SEAL = HERE/'sealed222.json'
METHODS = ('old','alone','fixed','common','separate')


def pins():
    paths = (Path(__file__),HERE/'PLAN222.md',HERE/'fit222.py',MODEL,a.SEAL,HERE/'fit221.py',
             a.LAB/'phase_request_handler_history.py')
    return {f.name:a.c.digest(f) for f in paths}


def encode(raw):
    return [b64encode(zlib.compress(raw,9)).decode('ascii'),len(raw)//len(METHODS),a.pin(raw)]


def decode(info):
    body,n,digest = info
    raw = zlib.decompress(b64decode(body,validate=True))
    check(a.pin(raw)==digest and len(raw)==n*len(METHODS))
    return raw


def forecasts(events,i,mode,baseline,pred):
    tracker = HandlerHistory()
    out = bytearray()
    for j,kind,options in examples(events,i,mode,tracker):
        pos = len(out)//len(METHODS)
        out.append(baseline[4*pos+2])
        out.extend(pred.decisions(options,kind))
    check(tracker.reason is None and len(out)==len(baseline)//4*len(METHODS))
    return bytes(out)


def freeze(folder):
    old = json.loads(a.SEAL.read_bytes())
    check(old['pins']==a.pins())
    prior = json.loads(a.MODEL.read_bytes())
    estimate = HandlerPhase(json.loads(MODEL.read_bytes()))
    stamp = pins()
    jobs = {}
    for part in a.PARTS:
        totals = Counter()
        for i,rec in enumerate(a.source(folder,part)):
            events = list(timed(rec))
            previous = a.timeline(rec)
            baselines = {}
            for mode in a.MODES:
                key = f'{part}/{i}/{mode}'
                restored = a.heldout(previous,i,mode,prior)
                check(a.fingerprint({key:restored})[key]==old['jobs'].pop(key))
                baselines[mode] = restored[0]
            for mode in MODES:
                baseline = baselines[mode.removeprefix('both_')]
                raw = forecasts(events,i,mode,baseline,estimate)
                jobs[f'{part}/{i}/{mode}'] = encode(raw)
                totals[mode] += len(raw)//len(METHODS)
        check(totals==dict.fromkeys(MODES,a.N[part]))
        print(part,totals['clean'],flush=True)
    check(not old['jobs'] and stamp==pins())
    return dict(pins=stamp,jobs=jobs,methods=list(METHODS))


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = freeze(Path(sys.argv[1]))
    print(verify_or_write(SEAL,result,len(sys.argv)==3))
