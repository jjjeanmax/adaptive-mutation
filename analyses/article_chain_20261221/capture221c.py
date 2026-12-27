"""Pre-score paired estimates with byte-level replication of the previous policy."""
from collections import Counter
import json
from pathlib import Path
import sys

import capture221 as a
from capture221 import HERE, LAB, pin, c, check, verify_or_write
from fit221c import MODEL
from phase_request_joint_lines import PairPhase, Alternatives

SEAL = HERE/'sealed221c.json'
METHODS = ('old','old_cal','joint','joint_cal')


def pins():
    paths = (Path(__file__),HERE/'PLAN221C.md',HERE/'fit221c.py',MODEL,
             a.SEAL,LAB/'phase_request_joint_lines.py')
    return {f.name:c.digest(f) for f in paths}


def forecasts(folder,part):
    old = json.loads(a.SEAL.read_bytes())
    check(old['pins']==a.pins())
    prior = json.loads(a.MODEL.read_bytes())
    model = json.loads(MODEL.read_bytes())
    estimate = PairPhase(prior,model['forest'])
    records = a.source(folder,part)
    out = {}
    counts = Counter()
    for i,rec in enumerate(records):
        events = a.timeline(rec)
        for mode in a.MODES:
            key = f'{part}/{i}/{mode}'
            raw,reason,limit = a.heldout(events,i,mode,prior)
            check(a.fingerprint({key:(raw,reason,limit)})[key]==old['jobs'][key])
            new = bytearray()
            tracker = Alternatives()
            for _,options in a.lines(events,i,mode,tracker):
                new.extend(estimate.compare(options,model['cuts']))
            check(reason is None and tracker.reason is None and new[::4]==raw[2::4])
            out[key] = bytes(new)
            counts[mode] += len(new)//4
    check(counts==dict.fromkeys(a.MODES,a.N[part]))
    return records,out


def fingerprint(jobs):
    return {key:[pin(raw),len(raw)//4] for key,raw in jobs.items()}


def freeze(folder):
    stamp = pins()
    jobs = {}
    for part in a.PARTS:
        _,out = forecasts(folder,part)
        jobs.update(fingerprint(out))
        print(part,len(out),flush=True)
    check(stamp==pins())
    return dict(pins=stamp,jobs=jobs,methods=list(METHODS))


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = freeze(Path(sys.argv[1]))
    print(verify_or_write(SEAL,result,len(sys.argv)==3))
