"""Paired context check and historical inline read within one invocation."""
from contextlib import closing
from pathlib import Path
from random import Random
import sqlite3
import sys
import inline143 as first
from phase_request_checked import receive as checked
from switch143 import (p, f, v, MODES, SIZES, read, save, digest, check, HERE, Query,
                       PreparedObserver, Witness, Completion, Switches, clock)
SEED = 143301
NAME = 'times143c'
TRACE = '104047fc5d46567b238010905e21ecd3c3a6b17c83af98f1930cf0a4fb6c400c'


def pins():
    return dict(first.pins(),**{f.name:digest(f) for f in
                (Path(__file__),HERE/'PLAN143C.md',p.LAB/'phase_request_checked.py')})


def triple(db,n,models,tick,q,service,rng,inline):
    current = Query(*q)
    receiving = Query(*q)
    order = [0,1,2]
    rng.shuffle(order)
    results = [None]*3
    for k in order:
        owner = models[k-1] if k else None
        start = clock()
        if k==1:
            value = checked(owner,owner.version,tick,q,current,start,True,owner.owner,receiving,
                               start,True,service,service)
        elif k==2:
            value = inline(owner,owner.version,tick,q,current,start,True,owner.owner,receiving,
                           start,True,service,service)
        if k:
            ready = clock()-start
        total = sum(v for v, in db.execute('SELECT v FROM t WHERE k < ?',(n,)))
        elapsed = clock()-start
        check(elapsed>0 and total==n*(n-1)//2)
        results[k] = (value,ready,elapsed) if k else elapsed
    control,a,b = results
    return (a[0],b[0]),(control,*a[1:],*b[1:])


def replay(db,n,mode,i,rows,copies,model,rng,receive,inline):
    observers = [Switches(PreparedObserver(*model),receive) for _ in range(2)]
    trace,masks = [],[]
    objects = {row[1][0]:row[1][2][0] for row in rows}
    status = {a[0]:b[1] for _,a,b in rows}
    services = {}
    missing = iter(p.m.losses(len(rows),mode,i) if mode!='empty' else (True,)*len(rows))
    for tick,calls in f.groups(rows):
        for q,_ in calls:
            service = services.setdefault(objects[q.request],len(services))
            values,times = triple(db,n,observers,tick,q,service,rng,inline)
            trace.append(times)
            masks.append(values)
        batch = []
        for q,after in calls:
            src,bit = copies[q.request,q.before,after,objects[q.request]]
            w = Witness(q,after,tick,src,bit) if src else None
            gap = next(missing)
            batch.append((Completion(q,after,200 if gap else status[q.request],not gap),w))
        group = tuple(batch)
        for instance in observers:
            check(instance.finish(tick,group,complete=True))
    check(next(missing,None) is None)
    return masks,p.coded(trace)


def collect(root):
    import _phase_receive as ext
    import _phase_inline as inline
    p.provenance(root)
    frozen = pins()
    rng = Random(SEED)
    check(digest(HERE/'times143.json')==TRACE)
    old = read('times143')['batches']
    model = p.models()
    batches = {}
    with closing(sqlite3.connect(':memory:')) as db:
        db.execute('CREATE TABLE t(k INTEGER PRIMARY KEY, v INTEGER)')
        db.executemany('INSERT INTO t VALUES(?,?)',((j,j) for j in range(256)))
        db.commit()
        runs = [(n,m,0) for m in MODES for n in SIZES]+[(1,'clean',1),(1,'clean',2)]
        archives = list(p.m.source(root))
        for n,mode,rep in runs:
            for i,r in enumerate(archives):
                rows = p.m.incoming(r)
                copies = {k:(src,bit) for k,src,bit in v.s.a.support(r['events'])}
                masks,trace = replay(db,n,mode,i,rows,copies,model,rng,ext.receive,inline.read)
                key = f'{n}/{mode}/{i}'
                previous = p.unpack(old[key][1])
                parity = sum(a==b==x[2] for (a,b),x in zip(masks,previous,strict=True))
                batches[key+'/'+str(rep)] = (parity,p.coded(masks),trace)
    check(frozen==pins() and len(batches)==120)
    return dict(seed=SEED,pins=frozen,python=list(sys.version_info[:3]),batches=batches)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/(NAME+'.json')).exists())
    save(NAME,collect(Path(sys.argv[1])),sys.argv[2:])
