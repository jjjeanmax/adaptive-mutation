"""Paired passive local measurements without reference-label joins."""
from contextlib import closing
from pathlib import Path
from random import Random
import sqlite3
import sys
import request141 as f
import stream141 as v
from cost141 import (Observer, Query, Witness, Completion, MODES, SIZES, HERE, check,
                     clock, digest, p, read, save)
from phase_request_ready import PreparedObserver

SEED = 142701
NAME = 'times142'
WAYS = ('serial','cursor','entry')


def pins():
    files = [Path(__file__),HERE/'PLAN142.md',HERE/'cost141.py',HERE/'stream141.json',
             HERE/'table139.json',HERE/'request141.py',HERE/'stream141.py']
    files += [p.LAB/('phase_request_'+x+'.py') for x in
              ('history','run','partial','transition','observer','ready')]
    return {f.name:digest(f) for f in files}


def paired(db,n,models,tick,q,rng):
    current = Query(*q)
    order = [0,1,2,3]
    rng.shuffle(order)
    values = [None]*4
    for k in order:
        obs = models[k-1] if k else None
        start = clock()
        if k==3:
            answer = obs.decide(tick,q,current,live=True,version=obs.version)
            ready = clock()-start
        cursor = db.execute('SELECT v FROM t WHERE k < ?',(n,))
        if k==1:
            answer = obs.decide(tick,q,current,live=True)
            ready = clock()-start
        elif k==2:
            answer = obs.decide(tick,q,current,live=True,version=obs.version)
            ready = clock()-start
        total = sum(v for v, in cursor)
        elapsed = clock()-start
        check(total==n*(n-1)//2 and elapsed>0)
        values[k] = (answer,ready,elapsed) if k else elapsed
    control,a,b,c = values
    check(a[0]==b[0]==c[0] and a[0].reason!='invalid')
    return a[0],(control,*a[1:],*b[1:],*c[1:])


def replay(db,n,mode,i,rows,copies,model,rng):
    instances,cold = [],[]
    for klass in (Observer,PreparedObserver,PreparedObserver):
        start = clock()
        obs = klass(*model)
        cold.append(clock()-start)
        instances.append(obs)
    answers,trace,updates = [],[],[]
    objects = {row[1][0]:row[1][2][0] for row in rows}
    status = {a[0]:b[1] for _,a,b in rows}
    mask = iter(p.m.losses(len(rows),mode,i) if mode!='empty' else (True,)*len(rows))
    for tick,calls in f.groups(rows):
        for q,_ in calls:
            answer,times = paired(db,n,instances,tick,q,rng)
            answers.append(answer)
            trace.append(times)
        batch = []
        for q,after in calls:
            src,bit = copies[q.request,q.before,after,objects[q.request]]
            witness = Witness(q,after,tick,src,bit) if src else None
            gap = next(mask)
            batch.append((Completion(q,after,200 if gap else status[q.request],not gap),witness))
        group = tuple(batch)
        durations = [None]*3
        order = [0,1,2]
        rng.shuffle(order)
        for k in order:
            obs = instances[k]
            start = clock()
            ok = obs.finish(tick,group,complete=True)
            durations[k] = clock()-start
            check(ok)
        updates.append(durations)
    check(next(mask,None) is None)
    return p.sha256(p.pack(answers)).hexdigest(),p.coded((cold,trace,updates))


def collect(root):
    p.provenance(root)
    rng = Random(SEED)
    model = p.models()
    batches = {}
    sealed = read('stream141')['marks']
    frozen = pins()
    with closing(sqlite3.connect(':memory:')) as db:
        db.execute('CREATE TABLE t(k INTEGER PRIMARY KEY, v INTEGER)')
        db.executemany('INSERT INTO t VALUES(?,?)',((j,j) for j in range(256)))
        db.commit()
        for i,r in enumerate(p.m.source(root)):
            rows = p.m.incoming(r)
            copies = {k:(src,bit) for k,src,bit in v.s.a.support(r['events'])}
            for mode in MODES:
                for n in SIZES:
                    mark,data = replay(db,n,mode,i,rows,copies,model,rng)
                    check(mark==sealed[f'{mode}/{i}'])
                    batches[f'{n}/{mode}/{i}'] = (mark,data)
    check(frozen==pins() and len(batches)==96)
    return dict(seed=SEED,pins=frozen,batches=batches)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/(NAME+'.json')).exists())
    save(NAME,collect(Path(sys.argv[1])),sys.argv[2:])
