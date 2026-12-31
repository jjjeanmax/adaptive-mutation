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
sys.path.insert(0,str(LAB))
from phase_movement_demand import Movement, prepare, accept, UNKNOWN


def require(ok, label):
    if not ok:
        raise ValueError(label)


def digest(x):
    return sha256(json.dumps(x,separators=(',',':')).encode()).hexdigest()


def database():
    db=sqlite3.connect(':memory:',isolation_level=None)
    db.executescript("""
        create table log(worker, revision, serial primary key, point, balance, previous,
                         pending, manual);
        create table jobs(worker, revision, serial primary key);
        create trigger create_job after insert on log
        when new.manual=1 or (new.pending=0 and new.previous>=new.point
                              and new.balance<new.point)
        begin
          insert into jobs values(new.worker,new.revision,new.serial);
        end;
        create table catalog(k integer primary key, code integer);
        insert into catalog values(1,317);
        create table reads(serial primary key, value);
        create table received(serial primary key, units, value);
        create table links(serial primary key, destination);
    """)
    return db


def issue(db,row,manual,active,mode):
    # The source record exists before the job insertion. All sinks get
    # precisely the same row. The mode goes to the consumer only after read.
    start=now()
    prediction=prepare(row) if active else None
    prepared=now()
    db.execute('insert into log values(?,?,?,?,?,?,?,?)',
               (*row.key,row.threshold,row.after,row.before,row.pending,int(manual)))
    check=db.execute('delete from jobs where serial=? returning worker,revision,serial',
                     (row.key[2],)).fetchall()
    taken=now()
    if not check:
        return None
    key,=check
    answer=accept(prediction,key) if active else None
    delivered=now()
    # Ordinary routing local to the consumer, independent of the forecast.
    serial=key[2]
    before=now()
    value,=db.execute('select code from catalog where k=1').fetchone()
    db.execute('insert into reads values(?,?)',(serial,value))
    if mode!=1:
        db.execute('insert into received values(?,?,?)',(serial,row.threshold-row.after,value))
    if mode!=0:
        db.execute('insert into links values(?,?)',(serial,value))
    return key, answer, (start,prepared,taken,delivered,before)


def outcome(db,serial):
    return db.execute("""
        select worker, revision, log.serial, balance, point, r.value, s.units,
               s.value, l.destination
        from log left join reads r using(serial)
        left join received s using(serial) left join links l using(serial)
        where log.serial=?
    """,(serial,)).fetchone()


def collect(repeat):
    rng=random.Random(400002 if repeat==120 else 401202)
    worlds = [[database() for _ in range(3)] for _ in range(3)]
    rows=[]
    try:
        cases=[]
        for i in range(repeat):
            point=rng.randrange(15,100)
            after=point-rng.randrange(3,10)
            marks=(point-1,point+rng.randrange(6))
            for crossed,pending,mode in product(range(2),(False,True),range(3)):
                cases.append((i,point,after,marks[crossed],pending,mode,True))
            cases.append((i,point,after,marks[0],False,0,False))
            cases.append((i,point,after,marks[1],True,0,False))
        rng.shuffle(cases)
        ids=rng.sample(range(1,10**8),len(cases))
        identity={}
        for fresh, (block,point,after,prior,pending,mode,manual) in zip(ids,cases,strict=True):
            serial=identity.setdefault((block,prior,pending,manual),fresh)
            active,ctrl,other=worlds[mode]
            row=Movement((1,1+block,serial),point,after,prior,pending)
            order=[0,1,2]
            rng.shuffle(order)
            trial={}
            for arm in order:
                db=(active,ctrl,other)[arm]
                trial[arm]=issue(db,row,manual and arm!=2,arm==0,mode)
            variants={}
            if trial[0]:
                key=trial[0][0]
                variants=dict(level=2 if after<point else 1,
                              crossing=2 if prior>=point>after else 1,
                              bound=trial[0][1])
                for name,change in (("balance",dict(before=None)),
                                    ("pending",dict(pending=None)),
                                    ("both",dict(pending=None,before=None))):
                    variants[name]=accept(prepare(row._replace(**change)),key)
                d=prepare(row)
                variants['worker']=accept(d,(2,key[1],serial))
                variants['revision']=accept(d,(1,key[1]+1,serial))
            rows.append((block,row,manual,mode,order,[trial[i] for i in range(3)],variants,
                         [outcome(db,serial) for db in (active,ctrl,other)]))
    finally:
        for world in worlds:
            for db in world:
                db.close()
    return rows


def score(rows,repeat):
    groups=defaultdict(Counter)
    clock=defaultdict(list)
    twins=defaultdict(Counter)
    for block,row,manual,mode,order,trials,variants,effects in rows:
        a,c,ref=trials
        require(effects[0]==effects[1],"observer impacted outcome")
        for t,e in zip(trials,effects,strict=True):
            require(e[:3]==row.key and (e[5] is not None)==bool(t),"read ledger")
            if t:
                require(t[0]==row.key and list(t[2])==sorted(t[2]),"clock")
        if not manual:
            require(not any(trials) and not variants,"unexpected dispatch")
            groups['no_work'].update(n=1)
            continue
        require(a and c and c[1] is None,"control missing")
        _,_,_,after,limit,read,units,moved,mapped=effects[0]
        require(read==317 and (units is None or units+after==limit and moved==read)
                and mapped in (None,read),"effect")
        use=(1 if units else 0)|(2 if mapped else 0)
        require(use==(1,2,3)[mode],"ledger classification")
        truth=2 if effects[2][5] is not None else 1
        require(not ref or effects[0]==effects[2],"different lookup")
        origin,early,accepted,delivered,before=a[2]
        t0,_,t1,_,read0=c[2]
        proposed=early<accepted and early-origin<read0-t0 and early-origin<250000000
        own=delivered<before
        absolute=delivered-origin<read0-t0
        relative=delivered-accepted<read0-t1
        timely=own and absolute and relative and delivered-origin<250000000
        for k,dt in dict(prepare=early-origin,bind=delivered-accepted,
                         control=read0-t0,room=read0-t1,
                         total=before-origin,excess=before-origin-(read0-t0)).items():
            clock[k].append(dt)
        twins[row][use]+=1
        for name,mask in variants.items():
            for kind in ('all','auto' if truth==2 else 'manual'):
                groups[name+'/'+kind].update(n=1,right=int(mask==truth),
                    unresolved=int(mask==UNKNOWN),excluded=int(not(mask&truth)))
        # Timing belongs only to the actually executed bound model.
        for tag in ('all','auto' if truth==2 else 'manual',
                    'first' if order.index(0)<order.index(1) else 'second'):
            groups['time/'+tag].update(n=1,early=int(proposed and a[1]==truth),
                own=int(own),absolute=int(absolute),relative=int(relative),
                strict=int(timely and a[1]==truth),ties=int(delivered-accepted==read0-t1))
        # Diagnostic only. Using the cause of the request as a surrogate for use.
        assumed=1 if a[1]==2 else 2
        groups['use/'+str(use)].update(n=1,auto=int(a[1]==2),manual=int(a[1]==1),
            exact=int(assumed==use),wrong=int(not assumed&use),omits=int(assumed!=use))
    require(len(twins)==4*repeat and all(g==Counter({1:1,2:1,3:1})
           for g in twins.values()),"matched uses")
    return dict(groups=dict(groups),identical_conditions=len(twins),
                timing_ns={k:dict(n=len(v),median=statistics.median(v),
                p95=sorted(v)[(95*len(v)+99)//100-1]) for k,v in clock.items()})


def main():
    if sys.argv[1:]==["--smoke"]:
        print(score(collect(2),2)['groups']['bound/all'])
        return
    require(not sys.argv[1:] and sys.version_info[:2]==(3,12),'command')
    seal_file=HERE/'seal400b.json'
    target=HERE/'results400b.json'
    require(not target.exists() and not seal_file.exists(),'existing files')
    rows=collect(120)
    seal=dict(program=subprocess.check_output(['git','rev-parse','HEAD'],cwd=HERE,text=True).strip(),
              cases=len(rows),observations=digest(rows),forecasts=digest([r[-2] for r in rows]),
              outcomes=digest([r[-1] for r in rows]))
    print(json.dumps(seal),flush=True)
    for _ in range(1800):
        if seal_file.exists():
            prior=subprocess.run(['git','show','HEAD:./seal400b.json'],cwd=HERE,capture_output=True)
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
