"""Evaluate the incremental observer on the unchanged numerical timing route of 264."""
from base64 import b64encode
from hashlib import sha256
from pathlib import Path
import json
import sys
import zlib
from unittest.mock import patch

import live264b as before
from live264b import HERE, a, base, check, t

DEST = HERE/'records265.zb64'
PREVIOUS = '0bd973039d2b435bb7d57f4a6fd40ace03df3ee9586edfe9ff8da1af2edd31c4'


def pins():
    paths = (Path(__file__),HERE/'PLAN265.md',Path(before.__file__),before.DEST,
             a.LAB/'phase_request_incremental.pyx',a.LAB/'build_phase_incremental.py',
             a.LAB/'phase_request_dispatch_tree.py')
    check(a.c.digest(before.DEST)==PREVIOUS)
    return before.pins() | {f.name:a.c.digest(f) for f in paths}


def implementation():
    sys.path.insert(0,str(a.LAB.parents[1]/'.venv'/'local265'))
    import phase_request_incremental as fast
    schema = json.loads(t.p.f.MODEL.read_bytes())

    def Incremental(model,rules):
        check(type(model) is t.CompletionModel)
        return fast.Incremental(schema,rules)
    return Incremental,sha256(Path(fast.__file__).read_bytes()).hexdigest()


def verify(root):
    cls,digest = implementation()
    records = json.loads(t.DEST.read_bytes())['records']
    rules = t.format262.table()
    tree = t.CompletionModel(json.loads(t.p.f.MODEL.read_bytes()))
    count = 0
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in t.MODES:
            obs = cls(tree,rules)
            stream = before.events(rec,i,mode)
            tickets = {}
            rows = []
            for at,q,receipts,notice,change,batch in stream:
                answer = obs.continuation(at,q,receipts,notice=notice,change=change,
                               proof=tickets.get(q.before),notes=batch)
                rows.append(answer)
                outcome,witness,length = next(stream)
                proof = obs.close(outcome,witness,size=length,access_source=witness is not None)
                check(not obs.broken)
                if q.before!=outcome.after:
                    tickets.pop(q.before,None)
                    tickets[outcome.after] = proof
            expected = t.unpack(records.pop(f'{i}/{mode}'))
            check(rows==[tuple(r[3:8]) for r in expected])
            count += len(rows)
    check(not records and count==6088*49)
    return dict(n=count,binary=digest)


def record(root):
    stamp = pins()
    checks = verify(root)
    print(checks,flush=True)
    cls,digest = implementation()
    check(checks['binary']==digest)
    with patch.object(before,'PreparedHistory',cls):
        stats = before.profile(root)
    with patch.object(base,'ContinuationHistory',cls):
        archive = base.capture(root)
    check(stamp==pins() and base.ContinuationHistory is t.ContinuationHistory)
    archive.update(variant=stamp,verified=checks,profile=stats)
    payload = json.dumps(archive,sort_keys=True,separators=(',',':')).encode('ascii')
    with DEST.open('xb') as f:
        f.write(b64encode(zlib.compress(payload,9))+b'\n')
    print(DEST.stat().st_size,a.c.digest(DEST))


if __name__ == '__main__':
    check(len(sys.argv)==3 and sys.argv[2] in ('--record','--verify'))
    if sys.argv[2]=='--verify':
        print(verify(Path(sys.argv[1])))
    else:
        check(not DEST.exists())
        record(Path(sys.argv[1]))
