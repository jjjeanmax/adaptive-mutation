"""Seal phase projections before joining reference intervals."""
from base64 import b64encode, b64decode
import json
from pathlib import Path
import sys
import zlib

import score233c as prev
from live233 import HERE, a, check, t, f, verify_or_write, DispatchModel, inputs, MODES
from phase_request_portable_history import PortableHistory
from phase_request_interrupted import Interrupted
from phase_request_two_lines import GAP

DEST = HERE/'forecasts234.json'
NAMES = ('original','notice','response','clear','late')


def pins():
    paths = (Path(__file__),HERE/'PLAN234.md',a.LAB/'phase_request_interrupted.py')
    return dict(base=prev.cap.pins(),prior=prev.LOCK,added={p.name:a.c.digest(p) for p in paths})


def alerts(rec,delay):
    # This archive has at most one switch per run. Do not expose future
    # changes, planned times, direction, phase, role or endpoint names.
    records = rec['mutations']
    check(len(records)<=1)
    if records:
        x = records[0]
        ends,seen = (round(x[k]*1e9) for k in ('completed_s','received_s'))
        check(0<=ends<=seen)
        return ends,seen+delay
    return None


def project(groups,notice,arm,model):
    observer = PortableHistory(model)
    tracker = Interrupted('notice' if arm=='late' else arm)
    observer.history = tracker
    raw = bytearray()
    for at,calls,receipts,results,_ in groups:
        current = None
        if arm in ('notice','late','clear') and notice and notice[1]<at:
            current,notice = notice,None
        # Same issue/consume contract as 233B, with notice delivery added.
        items = tracker.issue(at,calls,receipts,notice=current)
        for item in items:
            lane = observer.lanes[item.claimed]
            lane.post(item)
            q = item.call
            observer.entries.register(q,lane.choose(q.token,item))
        for q in calls:
            raw.extend(observer.entries.consume(q.token,q))
        observer.close(results)
    return bytes(raw)


def decode(record):
    encoded,n,digest = record
    raw = zlib.decompress(b64decode(encoded,validate=True))
    check(a.pin(raw)==digest and len(raw)==2*n and all(0<x<64 for x in raw))
    return list(zip(raw[::2],raw[1::2],strict=True))


def capture(root):
    stamp = pins()
    past = prev.load()
    model = DispatchModel(json.loads(f.MODEL.read_bytes()))
    records = {}
    for i,rec in enumerate(f.m.source(root)):
        for mode in MODES:
            groups = tuple(inputs(rec,i,mode,set()))
            key = f'{i}/{mode}'
            base = [pair[:2] for pair in prev.cap.decode(past.pop(key))]
            for arm in NAMES:
                notice = alerts(rec,GAP if arm=='late' else 0)
                raw = project(groups,notice,arm,model)
                entry = [b64encode(zlib.compress(raw,9)).decode('ascii'),len(base),a.pin(raw)]
                data = decode(entry)
                if arm=='original' or (not notice and arm!='response'):
                    check(data==base)
                if arm!='clear':
                    check(all(x[1]==y[1] for x,y in zip(data,base,strict=True)))
                records[key+'/'+arm] = entry
    check(stamp==pins() and not past and len(records)==120)
    return dict(pins=stamp,records=records,arms=list(NAMES))


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
