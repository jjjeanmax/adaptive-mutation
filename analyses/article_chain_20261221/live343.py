"""Local measured handoff. No connectivity. Output is sealed separately from scoring."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from time import perf_counter_ns as ns
import json
import multiprocessing as mp
import os
import random
import sqlite3
import sys
import zlib

HERE=Path(__file__).resolve().parent
LAB=HERE.parents[1]/'experiments/article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
import phase_first_consumer as p

BASE=Path('G:/dissertation/Lab02/series343')
DIR=BASE/'first'
ARMS=('control','early','race','late')
CASES=('main','hidden','ties','swap','revision','same','opaque','loss','mixed')
hashfile=lambda path:sha256(path.read_bytes()).hexdigest()


def check(ok):
    if not ok:
        raise ValueError('invalid trial or receipt')


def pins():
    return {f.name:hashfile(f) for f in (HERE/'PLAN343.md', HERE/'SPEC343.md',
            Path(__file__), HERE/'score343.py',Path(p.__file__))}


def bundles():
    rng=random.Random(343)
    result=[]
    docs={}
    for block in range(1,49):
        codes=rng.sample(range(9000,50000),32)
        docs[block]=[(i,c,rng.randint(10,300),rng.randint(2,27)) for i,c in enumerate(codes)]
        cells=[('main',f,k,h) for f in (1,2) for k in (0,1) for h in (0,1)]
        cells += [(tag,1+block%2,(block//2)%2,(block//4)%2) for tag in CASES[1:]]
        rng.shuffle(cells)
        for tag,field,reverse,flip in cells:
            pair=len(result)//(2*len(ARMS))+1
            task=rng.randrange(10**9,10**10)
            ids=rng.sample(range(100,999),2)
            events=rng.sample(range(5),5)
            sets=[events[:2]+[events[4]],events[2:4]+[events[4]]]
            needs=[p.Need(w,sum(1<<j for j in req),2) for w,req in zip(ids,sets)]
            channels=[field,field] if tag=='same' else [0,field][::(-1 if reverse else 1)]
            if tag=='mixed':
                # New distribution. Two work items, larger intersecting sets.
                events=rng.sample(range(9),9)
                sets=[events[:4]+events[6:8],events[3:7]+[events[8]]]
                needs=[p.Need(w,sum(1<<j for j in req),rng.randint(3,5))
                       for w,req in zip(ids,sets)]
            rng.shuffle(needs)
            scope=p.Scope(block,task,1,1,block,7,1)
            each=[]
            for member in (0,1):
                a,b=(events[:2],events[2:4])[::(-1 if member else 1)]
                if tag=='mixed':
                    seq=rng.sample(events,len(events))
                    ranks=[i//3 for i in range(len(seq))]
                elif tag=='ties':
                    seq=[a[0],b[0],events[4],a[1],b[1]]
                    ranks=[0,0,1,2,2]
                elif tag=='opaque':
                    seq=events[:]
                    ranks=[0,0,1,1,2]
                else:
                    seq=a[::(-1 if flip else 1)]+b+[events[4]]
                    ranks=[0,0,1,1,2]
                if tag=='hidden':
                    ranks=[0]*len(seq)
                for arm in ARMS:
                    each.append(dict(pair=pair,block=block,member=member,arm=arm,tag=tag,
                         seq=seq,ranks=ranks,needs=tuple(needs),scope=scope,
                         channels=dict(zip(ids,channels)),tie=ids[member]))
            rng.shuffle(each)
            result.extend(each)
    return docs,result


def observer(channel):
    # This process receives only order constraints, a binding and the two
    # published requirements. No dispatch position or result is passed.
    channel.send('ready')
    while True:
        packet=channel.recv()
        if packet is None:
            return
        scope,start,closed,before,needs=packet
        arrived=ns()
        view=p.View(scope,start,arrived,start+1_000_000_000,closed,before,needs,True)
        answer=p.candidates(view,scope,ns())
        sent=ns()
        channel.send((view,answer,sent))


def source(documents):
    db=sqlite3.connect(':memory:')
    db.execute('PRAGMA temp_store=MEMORY')
    db.execute('CREATE TABLE data(doc,k,code,units,price,PRIMARY KEY(doc,k))')
    for doc,rows in documents.items():
        db.executemany('INSERT INTO data VALUES (?,?,?,?,?)',((doc,*row) for row in rows))
    return db


def receiver_setup(db):
    db.executescript("""
        CREATE TABLE membership(slot INTEGER,k INTEGER,minimum INTEGER,PRIMARY KEY(slot,k));
        CREATE TABLE accepted(k INTEGER PRIMARY KEY,seq INTEGER,bucket INTEGER);
        CREATE TABLE outcomes(run INTEGER PRIMARY KEY,who INTEGER,cost INTEGER,beg INTEGER,applied INTEGER);
        CREATE TABLE details(run INTEGER,k INTEGER,val INTEGER,PRIMARY KEY(run,k));
        CREATE TABLE traces(run INTEGER,k INTEGER,seq INTEGER,bucket INTEGER,PRIMARY KEY(run,k));
    """)


def dispatch(db,job):
    db.execute('DELETE FROM membership')
    db.execute('DELETE FROM accepted')
    for u in job['needs']:
        db.executemany('INSERT INTO membership VALUES (?,?,?)',
           ((u.slot,k,u.threshold) for k in range(len(job['seq'])) if (1<<k)&u.requires))
    claimant=None
    for i,(k,bucket) in enumerate(zip(job['seq'],job['ranks'],strict=True)):
        db.execute('INSERT INTO accepted VALUES (?,?,?)',(k,i,bucket))
        if claimant is None:
            ready=[z[0] for z in db.execute("""
                SELECT slot FROM membership JOIN accepted USING(k)
                GROUP BY slot HAVING COUNT(*) >= MIN(minimum)""")]
            if ready:
                claimant=ready[0] if len(ready)==1 else job['tie']
    check(claimant is not None)
    return claimant


def snapshot(db,job,start):
    marks=list(db.execute('SELECT k,bucket FROM accepted ORDER BY k'))
    order=tuple(sum(1<<j for j,t in marks if t<at) for i,at in marks)
    return job['scope'],start,job['tag']!='loss',order,job['needs']


def apply(db,src,run,doc,who,field):
    begin=ns()
    data=src.execute('SELECT k,code,units,price FROM data WHERE doc=? ORDER BY k',(doc,)).fetchall()
    use=ns()
    cost=sum(x*y for _,_,x,y in data)
    db.execute('INSERT INTO outcomes VALUES(?,?,?,?,?)',(run,who,cost,begin,use))
    if field:
        db.executemany('INSERT INTO details VALUES(?,?,?)',((run,row[0],row[field]) for row in data))
    return begin,use


def trial(db,src,run,job,channel,listener):
    start=ns()
    who=dispatch(db,job)
    arm,tag=job['arm'],job['tag']
    result={}
    if arm in ('race','early'):
        packet=snapshot(db,job,start)
    active=job['scope']
    effects=job['channels'].copy()
    if tag in ('swap','revision'):
        a,b=effects
        effects[a],effects[b]=effects[b],effects[a]
        if tag=='revision':
            active=active._replace(revision=2)

    def receive():
        view,choice,sent=channel.recv()
        received=ns()
        check(view.scope==job['scope'])
        slots=p.register(view,active,choice,received)
        value=p.projected(slots,job['channels'])
        result.update(slots=slots,projected=value,raw=choice,arrival=view.arrived,
                      sent=sent,received=received,order=view.before,
                      complete=view.closed,active=active)
        registered=ns()
        if registered>=view.expires or registered-start>p.LIMIT_NS:
            result.update(slots=(),projected=())
        result['registered']=registered
    if arm=='race':
        future=listener.submit(receive)
        channel.send(packet)
    if arm=='early':
        channel.send(packet)
        receive()
    begin,use=apply(db,src,run,job['block'],who,effects[who])
    if arm=='late':
        channel.send(snapshot(db,job,start))
        receive()
    if arm=='race':
        future.result()
    db.execute('INSERT INTO traces SELECT ?,k,seq,bucket FROM accepted',(run,))
    return dict(result,run=run,start=start,begin=begin,use=use)


def capture(directory):
    check(directory.resolve().drive.upper()=='G:' and not directory.exists())
    directory.mkdir()
    original=pins()
    docs,jobs=bundles()
    src=source(docs)
    db=sqlite3.connect(directory/'actual.sqlite')
    db.execute('PRAGMA temp_store=MEMORY')
    receiver_setup(db)
    left,right=mp.Pipe()
    worker=mp.Process(target=observer,args=(right,))
    worker.start()
    right.close()
    listener=ThreadPoolExecutor(max_workers=1)
    listener.submit(ns).result()
    try:
        check(left.recv()=='ready')
        raw=[]
        for i,job in enumerate(jobs):
            raw.append(trial(db,src,i,job,left,listener))
            if i%256==255:
                db.commit()
        db.commit()
    finally:
        listener.shutdown()
        left.send(None)
        worker.join(timeout=10)
        left.close()
        db.close()
        src.close()
    check(worker.exitcode==0 and original==pins() and len(raw)==6144)
    for name,payload in [('predictions',raw),('assignments',dict(docs=docs,jobs=jobs))]:
        with (directory/(name+'.z')).open('xb') as f:
            f.write(zlib.compress(json.dumps(payload,separators=(',',':')).encode(),9))
    seal=dict(pins=original,n=len(raw),files={p.name:hashfile(p) for p in directory.iterdir()})
    with (directory/'seal.json').open('x',encoding='utf8',newline='\n') as out:
        json.dump(seal,out,sort_keys=True,indent=2)
        out.write('\n')
    print(hashfile(directory/'seal.json'),len(raw))


if __name__=='__main__':
    check(sys.argv[1:]==['--collect-once'])
    capture(DIR)
