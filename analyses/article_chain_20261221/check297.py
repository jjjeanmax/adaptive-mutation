"""Differential replay. Compare state after each input without assigning any label."""
from collections import Counter
import json
from hashlib import sha256
from pathlib import Path
import sys
import live277d as old
from live277d import a, t, check, MODES, HERE

OUT = HERE/'equivalence297.json'


def engines():
    sys.path.insert(0,str(a.LAB.parents[1]/'.venv'/'local297'))
    import phase_request_dense as dense
    baseline,binary = old.fast.implementation()
    schema = json.loads(t.p.f.MODEL.read_bytes())
    version = sha256(Path(dense.__file__).read_bytes()).hexdigest()
    check(binary=='3a7f6ca0f6bfe64765a358204b0f97b87ec07a98ddebb5c89e9df8a113c25c55')
    return baseline, lambda model,rules:dense.Incremental(schema,rules), binary,version


def delta():
    paths = (Path(__file__),HERE/'PLAN297.md',a.LAB/'phase_request_dense.pyx',
             a.LAB/'build_phase_dense.py',Path(old.__file__),old.DEST,
             a.LAB/'tests/test_phase_request_dense.py')
    return {p.name:a.c.digest(p) for p in paths}


def compare(root):
    left,right,_,_ = engines()
    model = t.CompletionModel(json.loads(t.p.f.MODEL.read_bytes()))
    rules = t.format262.table()
    counts = Counter()
    digest = sha256()
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in MODES:
            old_new = [(factory(model,rules),{}) for factory in (left,right)]
            case,_,offset = mode.partition('/')
            events = old.observations(rec,i+int(offset or 0),case)
            last = -1
            for at,q,receipts,notice,change,batch in events:
                estimates = []
                for o,proofs in old_new:
                    estimates.append(o.continuation(at,q,receipts,notes=batch,notice=notice,
                                     proof=proofs.get(q.before),change=change))
                check(estimates[0]==estimates[1])
                digest.update(bytes(estimates[0]))
                r,bit,size = next(events)
                tickets = []
                for o,proofs in old_new:
                    ticket = o.close(r,bit,size=size,access_source=bit is not None)
                    check(not o.broken)
                    tickets.append(ticket is not None)
                    if q.before!=r.after:
                        proofs.pop(q.before,None)
                        proofs[r.after] = ticket
                check(tickets[0]==tickets[1] and old_new[0][0].snapshot()==old_new[1][0].snapshot())
                counts.update(n=1,tied=int(at==last),rotation=int(q.before!=r.after),
                              note=len(batch),proof=int(tickets[0]))
                last = at
        print(i,counts['n'],flush=True)
    check(counts['n']==298312)
    return dict(pins=delta(),counts=counts,answers=digest.hexdigest())


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(t.verify_or_write(OUT,compare(Path(sys.argv[1])),len(sys.argv)==3))
