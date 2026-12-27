"""Calibrate task-local expansion on r05 train/validation only."""
from bisect import bisect_right
from collections import Counter, defaultdict
from fractions import Fraction
from pathlib import Path
import json
import sys

import fit222 as f
from fit222 import a, check, HERE, verify_or_write
from phase_request_boundary_risk import key_at, lookup, validate, ALL

SPEC = HERE/'risk229.json'
SPAN = 16_000_000


def observations(folder,part):
    check(part in ('train','validation'))
    base = f.HandlerPhase(json.loads(f.MODEL.read_bytes()))
    for i,r in enumerate(a.source(folder,part)):
        ref = a.ARCH.p.targets(r)
        events = list(f.timed(r))
        truth = r['truth']
        times = [entry['time_s'] for entry in truth]
        for mode in f.MODES:
            tracker = f.HandlerHistory()
            for j,kind,states in f.examples(events,i,mode,tracker):
                check(states and tracker.reason is None)
                lane,q = ref[j]
                if lane is None:
                    continue
                q = q if lane else 0
                future = 1<<q
                if part=='train' and lane:
                    at = r['events'][j]['received_s']
                    pos = bisect_right(times,at)
                    if pos<len(times) and times[pos]<r['observation_end_s'] and (
                            times[pos]-at)*1e9<=SPAN:
                        future |= 1<<truth[pos]['state']
                keys = []
                for x in {s[lane] for s in states if s[lane] is not None}:
                    bit = base.decisions({(x,None)},kind)[2]
                    keys.append(key_at(x,bit))
                check(keys)
                yield mode,q,future,keys
            check(tracker.reason is None)


def train(rows):
    by_key = defaultdict(Counter)
    count = 0
    for _,q,targets,keys in rows:
        count += 1
        w = Fraction(1,len(keys)*len(f.MODES))
        for key in keys:
            if key[0]!=ALL:
                for k in range(2,len(key)+1):
                    by_key[key[:k]][targets] += w
    check(count>0 and count%len(f.MODES)==0)
    result = {}
    for k,h in by_key.items():
        total = sum(h.values())
        if total<10:
            continue
        union = k[0]
        for mask in h:
            union |= mask
        result[k] = (100*(total-h.get(k[0],0))//total,union)
    return count,result


def calibrate(rows,table):
    histogram = defaultdict(Counter)
    n = 0
    for mode,q,_,keys in rows:
        n += 1
        if all(key[0]==1<<q for key in keys):
            risk = max(lookup(table,k)[0] for k in keys)
            histogram[q,mode][risk] += 1
    cuts = []
    audit = {}
    for q in range(6):
        def losses(cut):
            cells = {}
            for mode in f.MODES:
                h = histogram[q,mode]
                cells[mode] = [h.total(),sum(v for k,v in h.items() if k>=cut)]
            return cells
        for cut in range(1,102):
            cells = losses(cut)
            if all(total and 10*lost<=total for total,lost in cells.values()):
                audit[str(q)] = cells
                cuts.append(cut)
                break
    check(len(cuts)==6)
    return n,cuts,audit


def fit(folder):
    count,table = train(observations(folder,'train'))
    n,cuts,audit = calibrate(observations(folder,'validation'),table)
    out = dict(train=count,validation=n,window=SPAN,cuts=cuts,calibration=audit,
               rows=[[list(k),p,m] for k,(p,m) in sorted(table.items())],
               model=a.pin(f.MODEL.read_bytes().replace(b'\r\n',b'\n')))
    check(validate(out)==(tuple(cuts),table))
    print(count,n,cuts,len(table))
    return out


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(SPEC,fit(Path(sys.argv[1])),len(sys.argv)==3))
