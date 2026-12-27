"""Single-record measurement error in memory. Never change committed history."""
from copy import copy
from base64 import b64encode,b64decode
from pathlib import Path
import json
import sys
import zlib

import live233 as z
from live233 import HERE, a, check, t, f, verify_or_write
from phase_request_portable_history import PortableHistory
from phase_request_task_intake import TaskModel
from phase_request_two_lines import GAP

DEST = HERE/'forecasts233c.json'
PREV = '9a8adbc1709bc703a9bfd28fb452a2039b0db92a979c46c0bd8e81d05c58e93e'


def pins():
    paths = (Path(__file__),HERE/'PLAN233C.md',a.LAB/'phase_request_portable_history.py',
             a.LAB/'phase_request_task_intake.py')
    return dict(base=z.pins(),added={p.name:a.c.digest(p) for p in paths},previous=PREV)


def pair(observer,at,calls,receipts):
    history = observer.history
    items = observer.issue(at,calls,receipts)
    standard = [observer.entries.consume(q.token,q) for q in calls]
    candidates = history.live
    if (len(calls)!=1 or calls[0].before not in candidates or len(candidates)!=2
            or not all(v[3] for v in candidates.values())
            or not all(0<at-t<=GAP for t in history.last)):
        return [(*p,0,0) for p in standard]
    q, = calls
    original = candidates[q.before][0]
    other, = [k for k in candidates if k!=q.before]
    check(items[0].confirmed==original and candidates[other][0]!=original)
    return standard,original,other


def project(groups, model):
    observer = PortableHistory(model)
    buf = bytearray()
    for at,calls,receipts,results,bad in groups:
        if len(calls)==1:
            # Snapshot before intake. An alternative cannot write to the original.
            h = observer.history
            before = copy(h)
            before.live,before.seen = h.live.copy(),set()
            check(calls[0].token not in h.seen)
        answer = pair(observer,at,calls,receipts)
        if type(answer) is list:
            for row in answer:
                buf.extend(row)
        else:
            standard,lane,other = answer
            alternate = PortableHistory(model)
            alternate.history = before
            q = calls[0]._replace(before=other)
            item, = alternate.issue(at,(q,),receipts)
            check(item.confirmed==item.claimed==1-lane)
            buf.extend(standard[0])
            buf.extend(alternate.entries.consume(q.token,q))
        observer.close(results)
    return bytes(buf)


def decode(record):
    encoded,n,digest = record
    raw = zlib.decompress(b64decode(encoded,validate=True))
    check(a.pin(raw)==digest and len(raw)==4*n)
    out = list(zip(*[iter(raw)]*4,strict=True))
    check(all(0<x<=63 and 0<y<=63 and ((p==q==0) or (0<p<=63 and 0<q<=63))
              for x,y,p,q in out))
    return out


def capture(root):
    stamp = pins()
    verified = t.sealed()['jobs']
    check(a.c.digest(HERE/'records233b.zb64')==PREV)
    model = TaskModel(json.loads(f.MODEL.read_bytes()))
    records = {}
    for i,rec in enumerate(f.m.source(root)):
        for mode in z.MODES:
            key = f'{i}/{mode}'
            groups = z.inputs(rec,i,mode,set(verified[key]['faults']))
            raw = project(groups,model)
            records[key] = [b64encode(zlib.compress(raw,9)).decode('ascii'),len(raw)//4,a.pin(raw)]
    check(len(records)==24 and pins()==stamp)
    return dict(pins=stamp,records=records)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
