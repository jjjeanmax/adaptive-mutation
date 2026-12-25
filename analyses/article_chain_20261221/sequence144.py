"""Passive paired replay. Does not read client records or phase labels."""
from contextlib import closing
from pathlib import Path
from random import Random
import sqlite3
import sys
import checked143 as original
from switch143 import (p, f, v, MODES, SIZES, read, save, digest, check, HERE,
                       Query, Completion, Witness, Switches, PreparedObserver, clock)
from phase_request_sequence import Sequence, Result
from phase_request_checked import receive

TRACE = 'b8cad04ef3b1725ff306e7036bd97f27e794856c61a2a73262f7d41e9130217d'
NAME = 'times144'
SEED = 144101


def pins():
    return dict(original.pins(),**{f.name:digest(f) for f in
                (Path(__file__),HERE/'PLAN144.md',p.LAB/'phase_request_sequence.py',
                 HERE/'handover144.py',HERE/'handover144.json',HERE/'FRONTIER144.md')})


def measure(db,n,tick,q,svc,old,new,rng):
    cur,active = Query(*q),Query(*q)
    order = [0,1,2]
    rng.shuffle(order)
    out = [None]*3
    for k in order:
        start = clock()
        if k==1:
            a = receive(old,old.version,tick,q,cur,start,True,old.owner,active,
                        start,True,svc,svc)
        elif k==2:
            b = new.read(new.version,tick,q,cur,start,True,new.base.owner,active,
                         start,True,svc,svc)
        if k:
            ready = clock()-start
        total = sum(v for v, in db.execute('SELECT v FROM t WHERE k < ?',(n,)))
        elapsed = clock()-start
        check(elapsed>0 and total==n*(n-1)//2)
        out[k] = (ready,elapsed) if k else elapsed
    check(type(b) is Result)
    return (a,*b),(out[0],*out[1],*out[2])


def replay(db,n,rows,copies,model,rng,gaps):
    old = Switches(PreparedObserver(*model))
    new = Sequence(*model)
    observations = []
    trace = []
    updates = []
    services = {}
    objects = {row[1][0]:row[1][2][0] for row in rows}
    statuses = {a[0]:b[1] for _,a,b in rows}
    missing = iter(gaps)
    for tick,calls in f.groups(rows):
        for q,_ in calls:
            service = services.setdefault(objects[q.request],len(services))
            answers,times = measure(db,n,tick,q,service,old,new,rng)
            observations.append(answers)
            trace.append(times)
        batch = []
        for q,after in calls:
            src,bit = copies.get((q.request,q.before,after,objects[q.request]),(None,None))
            w = Witness(q,after,tick,src,bit) if src else None
            gap = next(missing)
            status = 200 if gap else statuses[q.request]
            batch.append((Completion(q,after,status,not gap),w))
        group = tuple(batch)
        costs = []
        for obj in (old,new):
            start = clock()
            ok = obj.finish(tick,group,complete=True)
            costs.append(clock()-start)
            check(ok)
        updates.append(costs)
    check(next(missing,None) is None)
    return observations,trace,updates


def collect(root):
    import _phase_inline
    import phase_request_checked
    check(phase_request_checked._read is _phase_inline.read)
    p.provenance(root)
    frozen = pins()
    check(digest(HERE/'times143c.json')==TRACE)
    earlier = read('times143c')['batches']
    model = p.models()
    batches = {}
    rng = Random(SEED)
    with closing(sqlite3.connect(':memory:')) as db:
        db.execute('CREATE TABLE t(k INTEGER PRIMARY KEY, v INTEGER)')
        db.executemany('INSERT INTO t VALUES(?,?)',((j,j) for j in range(256)))
        db.commit()
        for i,r in enumerate(p.m.source(root)):
            rows = p.m.incoming(r)
            copies = {k:(src,bit) for k,src,bit in v.s.a.support(r['events'])}
            check(len(copies)==len(rows))
            for mode in MODES:
                gaps = list(p.m.losses(len(rows),mode,i)) if mode!='empty' else [True]*len(rows)
                for n in SIZES:
                    answers,trace,updates = replay(db,n,rows,copies,model,rng,gaps)
                    key = f'{n}/{mode}/{i}'
                    prior = p.unpack(earlier[key+'/0'][1])
                    equal = sum(old==x[0]==x[1] for (old,_),x in zip(prior,answers,strict=True))
                    batches[key] = (equal,p.coded(answers),p.coded(trace),p.coded(updates))
    check(frozen==pins() and len(batches)==96)
    return dict(pins=frozen,seed=SEED,earlier=TRACE,python=list(sys.version_info[:3]),batches=batches)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/(NAME+'.json')).exists())
    save(NAME,collect(Path(sys.argv[1])),sys.argv[2:])
