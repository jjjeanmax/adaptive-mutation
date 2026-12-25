"""Passive measurements. No client returns or phase references consumed here."""
from contextlib import closing
from pathlib import Path
from random import Random
import sqlite3
import sys
import receive142 as prior
from receive142 import (p, f, v, MODES, SIZES, read, save, digest, check, HERE, Query,
                        PreparedObserver, Witness, Completion, clock)
from phase_request_switch import take, Switches

SEED = 143101
WAYS = ('separate','fused','switch')
NAME = 'times143'


def pins():
    files = [Path(__file__),HERE/'PLAN143.md',HERE/'cost141_trace.json',HERE/'order143.json',
             p.LAB/'phase_request_switch.py',p.LAB/'phase_request_native.c',
             p.LAB/'build_phase_receive.py']
    return dict(prior.pins(),**{f.name:digest(f) for f in files})


def measured(db,n,models,tick,q,service,rng,receive):
    current = Query(*q)
    receiving = Query(*q)
    order = [0,1,2,3]
    rng.shuffle(order)
    results = [None]*4
    for k in order:
        owner = models[k-1] if k else None
        start = clock()
        if k==1:
            value = take(owner,owner.version,tick,q,current,start,True,owner,receiving,start,True)
        elif k==2:
            value = receive(owner,owner.version,tick,q,current,start,True,owner,receiving,start,True)
        elif k==3:
            value = owner.read(owner.version,tick,q,current,start,True,owner.owner,receiving,
                               start,True,service,service)
        if k:
            ready = clock()-start
        total = sum(v for v, in db.execute('SELECT v FROM t WHERE k < ?',(n,)))
        elapsed = clock()-start
        check(elapsed>0 and total==n*(n-1)//2)
        results[k] = (value,ready,elapsed) if k else elapsed
    control,a,b,c = results
    return (a[0],b[0],c[0]),(control,*a[1:],*b[1:],*c[1:])


def replay(db,n,mode,i,rows,copies,model,rng,receive):
    models = (PreparedObserver(*model),PreparedObserver(*model),
              Switches(PreparedObserver(*model),receive))
    trace,masks = [],[]
    objects = {row[1][0]:row[1][2][0] for row in rows}
    status = {a[0]:b[1] for _,a,b in rows}
    services = {}
    missing = iter(p.m.losses(len(rows),mode,i) if mode!='empty' else (True,)*len(rows))
    for tick,calls in f.groups(rows):
        for q,_ in calls:
            service = services.setdefault(objects[q.request],len(services))
            values,times = measured(db,n,models,tick,q,service,rng,receive)
            trace.append(times)
            masks.append(values)
        batch = []
        for q,after in calls:
            src,bit = copies[q.request,q.before,after,objects[q.request]]
            witness = Witness(q,after,tick,src,bit) if src else None
            gap = next(missing)
            batch.append((Completion(q,after,200 if gap else status[q.request],not gap),witness))
        group = tuple(batch)
        for instance in models:
            check(instance.finish(tick,group,complete=True))
    check(next(missing,None) is None)
    return masks,p.coded(trace)


def collect(root):
    import _phase_receive as ext
    p.provenance(root)
    frozen = pins()
    rng = Random(SEED)
    prior_answers = read('cost141_trace')['batches']
    marks = read('stream141')['marks']
    model = p.models()
    batches = {}
    with closing(sqlite3.connect(':memory:')) as db:
        db.execute('CREATE TABLE t(k INTEGER PRIMARY KEY, v INTEGER)')
        db.executemany('INSERT INTO t VALUES(?,?)',((j,j) for j in range(256)))
        db.commit()
        for i,r in enumerate(p.m.source(root)):
            rows = p.m.incoming(r)
            copies = {k:(src,bit) for k,src,bit in v.s.a.support(r['events'])}
            for mode in MODES:
                for n in SIZES:
                    masks,trace = replay(db,n,mode,i,rows,copies,model,rng,ext.receive)
                    key = f'{n}/{mode}/{i}'
                    prior_rows = p.unpack(prior_answers.pop(key))[0]
                    check(p.sha256(p.pack(prior_rows)).hexdigest()==marks[f'{mode}/{i}'])
                    parity = sum(a==b==x[0] for (a,b,c),x in zip(masks,prior_rows,strict=True))
                    batches[key] = (parity,p.coded(masks),trace)
    check(frozen==pins() and len(batches)==96 and not prior_answers)
    return dict(seed=SEED,pins=frozen,python=list(sys.version_info[:3]),batches=batches)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/(NAME+'.json')).exists())
    save(NAME,collect(Path(sys.argv[1])),sys.argv[2:])
