"""Passive experiment with two in-memory work queues. No live services or accounts."""
from collections import defaultdict, Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import random
import sqlite3
import statistics
import subprocess
import sys
import time
from time import perf_counter_ns as now

HERE=Path(__file__).resolve().parent
LAB=HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path[:0] = [str(HERE),str(LAB)]
from phase_consumer_missing import View, infer, bind
from capture400b import digest, require


def database():
    db=sqlite3.connect(':memory:',isolation_level=None)
    db.executescript("""
        create table jobs(worker, revision, serial primary key);
        create table catalog(k integer primary key, code integer);
        create table stock(g integer primary key);
        create table links(dst integer primary key);
        create table reading(k integer primary key,code integer);
        create trigger use_read after insert on reading begin
            insert or ignore into stock values((new.code+3)/4);
            insert or ignore into links values(new.code);
        end;
    """)
    return db


def issue(db, view, hidden, observe):
    db.execute('delete from catalog')
    db.execute('delete from reading')
    db.execute('delete from stock')
    db.execute('delete from links')
    db.executemany('insert into stock values(?)',[(v,) for v in view.classes])
    db.executemany('insert into links values(?)',[(v,) for v in view.links])
    db.execute('insert into catalog values(1,?)',(hidden,))
    start=now()
    prediction=infer(view) if observe else None
    prepared=now()
    db.execute('insert into jobs values(?,?,?)',view.key)
    result=db.execute('delete from jobs where serial=? returning worker,revision,serial',
                      (view.key[2],)).fetchall()
    taken=now()
    key,=result
    answer=bind(prediction,key) if observe else None
    delivered=now()
    serial=key[2]
    before=now()
    db.execute('insert into reading select ?,code from catalog where k=1',(serial,))
    effect=db.execute("""select k,code,(select count(*) from stock),
                         (select count(*) from links) from reading""").fetchone()
    return answer,(start,prepared,taken,delivered,before),effect


def independent(mask):
    return sum(1<<j for j in range(4)
               if mask&(10 if j&1 else 5) and mask&(12 if j&2 else 3))


def collect(repeat):
    rng=random.Random(400003 if repeat==120 else 402102)
    db=database()
    rows=[]
    try:
        cases=[]
        for i in range(repeat):
            groups=rng.sample(range(1,800),2)
            codes=tuple(4*g-rng.randrange(4) for g in groups)
            for k,flags in enumerate(product((0,1),repeat=4)):
                key=(1,i+1,i*16+k+1)
                c=frozenset(v for v,f in zip(groups,flags[:2]) if f)
                l=frozenset(v for v,f in zip(codes,flags[2:]) if f)
                for hidden in codes:
                    cases.append((View(key,codes,c,l),hidden))
        rng.shuffle(cases)
        for view,hidden in cases:
            order=[0,1]
            rng.shuffle(order)
            trial={i:issue(db,view,hidden,bool(i)) for i in order}
            key,codes,classes,links=view
            wrong=(key[0],key[1]+1,key[2])
            stale=view._replace(classes=frozenset((i+3)//4 for i in codes)-classes,
                                links=frozenset(codes)-links)
            variants=dict(joint=trial[1][0], separate=independent(trial[1][0]),
                          no_classes=bind(infer(view._replace(classes=None)),key),
                          no_links=bind(infer(view._replace(links=None)),key),
                          revision=bind(infer(view),wrong),stale=bind(infer(stale),key))
            rows.append(((key,codes,sorted(classes),sorted(links)),order,variants,
                         [trial[i][1] for i in (0,1)],[trial[i][2] for i in (0,1)]))
    finally:
        db.close()
    return rows


def score(rows,repeat):
    groups=defaultdict(Counter)
    clock=defaultdict(list)
    copies=defaultdict(dict)
    for (key,codes,classes,links),order,variants,timings,effects in rows:
        require(effects[0]==effects[1],"effects")
        serial,x,a,b=effects[0]
        require(key[2]==serial and x in codes and x not in copies[key],"input")
        a -= len(classes)
        b -= len(links)
        require(a in (0,1) and b in (0,1),"transaction")
        actual=1<<(a+2*b)
        copies[key][x]=(variants,actual)
        t0,_,t1,_,read0=timings[0]
        start,early,accepted,delivered,before=timings[1]
        require(all(sorted(t)==list(t) for t in timings),"time")
        own=delivered<before
        absolute=delivered-start<read0-t0
        relative=delivered-accepted<read0-t1
        strict=own and absolute and relative and delivered-start<250000000
        for method,mask in variants.items():
            for kind in ('all',str(a+2*b)):
                groups[method+'/'+kind].update(n=1,exact=int(mask==actual),
                    excluded=int(not(mask&actual)),width=mask.bit_count())
        m=variants['joint']
        for k in ('all',str(a+2*b)):
            groups['time/'+k].update(n=1,early=int(early-start<read0-t0 and early<accepted
                    and early-start<250000000 and m==actual),own=int(own),
                absolute=int(absolute),relative=int(relative),
                strict=int(strict and m==actual),ties=int(delivered-accepted==read0-t1))
        for k,dt in dict(prepare=early-start,bind=delivered-accepted,control=read0-t0,
                         room=read0-t1,total=before-start,excess=before-start-(read0-t0)).items():
            clock[k].append(dt)
    require(len(copies)==repeat*16,"copies")
    for d in copies.values():
        (u,a),(v,b)=d.values()
        require(u==v and u['joint']==a|b,"joint image")
        require(u['joint']&u['separate']==u['joint'],"subset")
        groups['inputs'].update(n=1,narrow=int(u['joint']!=u['separate']),
                                conflicts=int(a!=b))
    return dict(groups=dict(groups),timing_ns={k:dict(n=len(v),median=statistics.median(v),
                p95=sorted(v)[(95*len(v)+99)//100-1]) for k,v in clock.items()})


def main():
    if sys.argv[1:]==["--smoke"]:
        print(score(collect(2),2)['groups']['joint/all'])
        return
    require(not sys.argv[1:] and sys.version_info[:2]==(3,12),'command')
    seal_file=HERE/'seal400c.json'
    target=HERE/'results400c.json'
    require(not target.exists() and not seal_file.exists(),'existing files')
    rows=collect(120)
    seal=dict(program=subprocess.check_output(['git','rev-parse','HEAD'],cwd=HERE,text=True).strip(),
              cases=len(rows),observations=digest(rows),forecasts=digest([r[2] for r in rows]),
              outcomes=digest([r[-1] for r in rows]))
    print(json.dumps(seal),flush=True)
    for _ in range(1800):
        if seal_file.exists():
            prior=subprocess.run(['git','show','HEAD:./seal400c.json'],cwd=HERE,capture_output=True)
            if prior.returncode==0 and json.loads(prior.stdout)==seal:
                break
        time.sleep(1)
    else:
        raise TimeoutError('no matching seal')
    require(digest(rows)==seal['observations'],'changed')
    result=score(rows,120)
    require(digest(rows)==seal['observations'],'mutated')
    with target.open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**result),f,sort_keys=True,indent=1)
        f.write('\n')
    print(result['groups']['time/all'])


if __name__=="__main__":
    main()
