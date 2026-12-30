"""One-shot prefix handoff in the receiving process. SQLite has its own trace."""
from pathlib import Path
import sys
import json
import random
import sqlite3
import zlib
from time import perf_counter_ns as ns

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live343 as l
from live343 import check, hashfile
import prefix343 as p

DIR=l.BASE/'prefix'
ARMS=('control','simple','prefix','queue')


def pins():
    return {f.name:hashfile(f) for f in (HERE/'PLAN343B.md',Path(__file__),Path(p.__file__),
        HERE/'score343b.py',Path(l.__file__),Path(l.p.__file__))}


def bundles():
    rng=random.Random(243433)
    docs={}
    jobs=[]
    for block in range(1,65):
        docs[block]=[(i,c,rng.randint(10,300),rng.randint(2,27))
                     for i,c in enumerate(rng.sample(range(9000,50000),32))]
        tags=['overlap']*4+['varied']*4+['loss','revise']
        rng.shuffle(tags)
        for tag in tags:
            pair=len(jobs)//8+1
            scope=(block,rng.randrange(10**9,10**10),1,1,block,7,1)
            ids=rng.sample(range(110,999),2)
            events=rng.sample(range(7),7)
            sets=[events[:5],events[2:]]
            th=[3,3]
            if tag=='varied':
                events=rng.sample(range(9),9)
                cut=rng.randrange(2,6)
                last=rng.randrange(cut+1,8)
                sets=[events[:last],events[cut:]]
                th=[rng.randint(2,len(x)) for x in sets]
            needs=[(s,sum(1<<j for j in req),k) for s,req,k in zip(ids,sets,th)]
            rng.shuffle(needs)
            batch=[]
            for member in range(2):
                groups=[events[:2],events[2:5],events[5:]][::(-1 if member else 1)]
                if tag=='varied':
                    rest=rng.sample(events,len(events))
                    groups=[]
                    while rest:
                        n=rng.randint(1,min(4,len(rest)))
                        groups.append(rest[:n])
                        rest=rest[n:]
                for g in groups:
                    rng.shuffle(g)
                tie=rng.choice(ids)
                for arm in ARMS:
                    batch.append(dict(pair=pair,block=block,member=member,arm=arm,tag=tag,
                        groups=groups,needs=tuple(needs),scope=scope,tie=tie))
            rng.shuffle(batch)
            jobs.extend(batch)
    return docs,jobs


def run(db,src,i,job):
    arm,tag,scope,needs=job['arm'],job['tag'],job['scope'],job['needs']
    registered=0
    choice=()
    claim=0
    pos=0
    first=0
    state=None
    seen=0
    start=ns()
    if arm in ('prefix','simple'):
        state=p.Prefix(scope,needs)
    db.execute('DELETE FROM membership')
    db.execute('DELETE FROM accepted')
    for s,req,k in needs:
        db.executemany('INSERT INTO membership VALUES (?,?,?)',
           ((s,j,k) for j in range(req.bit_length()) if (1<<j)&req))
    for group,events in enumerate(job['groups'],1):
        if state is not None and not state.decided and not state.broken:
            mask=sum(1<<j for j in events)
            state=p.arrive(state,scope,group,mask,tag!='loss',unique_end=arm=='simple')
            if state.decided:
                choice=state.possible
                seen=group
                registered=ns()
        for event in events:
            db.execute('INSERT INTO accepted VALUES (?,?,?)',(event,pos,group))
            pos+=1
            if not claim:
                ready=[v[0] for v in db.execute("""
                    SELECT slot FROM membership JOIN accepted USING(k)
                    GROUP BY slot HAVING COUNT(*) >= MIN(minimum)""")]
                if ready:
                    claim=ready[0] if len(ready)==1 else job['tie']
                    first=ns()
                    if arm=='queue':
                        choice=(claim,)
                        seen=group
                        registered=ns()
    check(claim)
    current=scope if tag!='revise' else scope[:-1]+(2,)
    decision=p.active(scope,current,choice,start,ns()) if arm!='control' else ()
    checked=ns()
    begin,use=l.apply(db,src,i,job['block'],claim,0)
    db.execute('INSERT INTO traces SELECT ?,k,seq,bucket FROM accepted',(i,))
    return dict(run=i,start=start,first=first,seen=seen,registered=registered,raw=choice,
        active=current,checked=checked,decision=decision,begin=begin,use=use)


def capture():
    check(DIR.resolve().drive.upper()=='G:' and not DIR.exists())
    original=pins()
    docs,jobs=bundles()
    check(len(jobs)==5120)
    DIR.mkdir()
    src=l.source(docs)
    db=sqlite3.connect(DIR/'actual.sqlite')
    try:
        db.execute('PRAGMA temp_store=MEMORY')
        l.receiver_setup(db)
        data=[]
        for i,job in enumerate(jobs):
            data.append(run(db,src,i,job))
            if i%256==255:
                db.commit()
        db.commit()
    finally:
        db.close()
        src.close()
    for name,payload in [('predictions',data),('assignments',dict(docs=docs,jobs=jobs))]:
        with (DIR/(name+'.z')).open('xb') as f:
            f.write(zlib.compress(json.dumps(payload,separators=(',',':')).encode(),9))
    check(original==pins())
    seal=dict(pins=original,n=len(data),files={f.name:hashfile(f) for f in DIR.iterdir()})
    with (DIR/'seal.json').open('x',encoding='utf8',newline='\n') as f:
        json.dump(seal,f,sort_keys=True,indent=2)
        f.write('\n')
    print(hashfile(DIR/'seal.json'),len(data))


if __name__=='__main__':
    check(sys.argv[1:]==['--collect-once'])
    capture()
