"""Replay in arrival order, without reading the label or the current outcome."""
from base64 import b64encode
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

import live297 as l
from live297 import a, t, HERE, check, MODES
import phase_request_transfer_refusal as r

DEST = HERE/'forecasts297b.json'


def pins():
    l.pins()
    files = (Path(__file__), HERE/'PLAN297B.md', Path(r.__file__),
             a.LAB/'tests/test_phase_transfer_refusal.py', l.test.OUT,
             Path(l.__file__))
    return {f.name:a.c.digest(f) for f in files}


def replay(root):
    stamp = pins()
    _,factory,_,_ = l.test.engines()
    model = t.CompletionModel(json.loads(t.p.f.MODEL.read_bytes()))
    rules = t.format262.table()
    digest = sha256()
    rows = {}
    n = 0
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in MODES:
            obs = factory(model,rules)
            proofs = {}
            monitor = r.Monitor()
            case,_,offset = mode.partition('/')
            events = l.observations(rec,i+int(offset or 0),case)
            data = bytearray()
            for at,q,receipts,notice,change,batch in events:
                pred = obs.continuation(at,q,receipts,notes=batch,notice=notice,
                                        proof=proofs.get(q.before),change=change)
                digest.update(bytes(pred))
                flag = monitor.issue(at,q,receipts,batch,change)
                data.extend((flag,*r.alternatives(pred.joint,flag)))
                n += 1
                result,bit,size = next(events)
                monitor.close(result)
                ticket = obs.close(result,bit,size=size,access_source=bit is not None)
                check(not obs.broken)
                if q.before != result.after:
                    proofs.pop(q.before,None)
                    proofs[result.after] = ticket
            rows[f'{i}/{mode}'] = b64encode(zlib.compress(data,9)).decode('ascii')
    check(n == 298312 and digest.hexdigest()==json.loads(l.test.OUT.read_bytes())['answers'])
    return dict(pins=stamp,n=n,arms=r.ARMS,rows=rows,base=digest.hexdigest())


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(t.verify_or_write(DEST,replay(Path(sys.argv[1])),len(sys.argv)==3))
