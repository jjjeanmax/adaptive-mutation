"""Randomized pairs with a one-shot local receipt. No ground truth used."""
from pathlib import Path
from random import Random
from contextlib import closing
import sqlite3
import sys
import speed142 as bench
from speed142 import (p, f, v, MODES, SIZES, read, save, digest, check, HERE, Query,
                      PreparedObserver, Witness, Completion, clock)
from phase_request_receive import Receipt

SEED = 142702
NAME = 'handoff142'


def pins():
    return dict(bench.pins(),**{f.name:digest(f) for f in
                (Path(__file__),HERE/'PLAN142B.md',p.LAB/'phase_request_receive.py')})


def pair(db,n,obs,tick,q,first):
    current = Query(*q)
    receiving = Query(*q)
    for k in (first,1-first):
        start = clock()
        if k:
            receipt = Receipt(obs,obs.version,tick,q,current,start,live=True)
            result = receipt.take(obs,receiving,start,live=True)
            delivered = clock()-start
        total = sum(v for v, in db.execute('SELECT v FROM t WHERE k < ?',(n,)))
        elapsed = clock()-start
        check(elapsed>0 and total==n*(n-1)//2)
        if k:
            end = elapsed
        else:
            control = elapsed
    return result,(first,control,delivered,end)


def collect(root):
    p.provenance(root)
    frozen = pins()
    rng = Random(SEED)
    model = p.models()
    batches = {}
    archived = read('cost141_trace')['batches']
    marks = read('stream141')['marks']
    with closing(sqlite3.connect(':memory:')) as db:
        db.execute('CREATE TABLE t(k INTEGER PRIMARY KEY, v INTEGER)')
        db.executemany('INSERT INTO t VALUES(?,?)',((j,j) for j in range(256)))
        db.commit()
        for i,r in enumerate(p.m.source(root)):
            rows = p.m.incoming(r)
            copies = {k:(src,bit) for k,src,bit in v.s.a.support(r['events'])}
            objects = {row[1][0]:row[1][2][0] for row in rows}
            status = {a[0]:b[1] for _,a,b in rows}
            for mode in MODES:
                for n in SIZES:
                    obs = PreparedObserver(*model)
                    trace,masks = [],[]
                    missing = iter(p.m.losses(len(rows),mode,i) if mode!='empty' else (True,)*len(rows))
                    for tick,calls in f.groups(rows):
                        for q,_ in calls:
                            value,times = pair(db,n,obs,tick,q,rng.randrange(2))
                            masks.append(value)
                            trace.append(times)
                        group = []
                        for q,after in calls:
                            src,bit = copies[q.request,q.before,after,objects[q.request]]
                            w = Witness(q,after,tick,src,bit) if src else None
                            gap = next(missing)
                            group.append((Completion(q,after,200 if gap else status[q.request],not gap),w))
                        check(obs.finish(tick,tuple(group),complete=True))
                    check(next(missing,None) is None)
                    key = f'{n}/{mode}/{i}'
                    prior = p.unpack(archived.pop(key))[0]
                    check(p.sha256(p.pack(prior)).hexdigest()==marks[f'{mode}/{i}'])
                    equal = sum(a==b[0] for a,b in zip(masks,prior,strict=True))
                    batches[key] = (p.sha256(p.pack(masks)).hexdigest(),equal,p.coded((masks,trace)))
    check(not archived and frozen==pins())
    return dict(seed=SEED,pins=frozen,batches=batches)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/(NAME+'.json')).exists())
    save(NAME,collect(Path(sys.argv[1])),sys.argv[2:])
