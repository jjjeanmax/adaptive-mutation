"""Finite catalog study. Only SQLite in memory. All workloads use the same read."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
import sqlite3
import statistics
import subprocess
import sys
import time
from time import perf_counter_ns as now
HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parents[1]/'experiments/article2-attack-state-lab-v02')]
from phase_finite_release import Program, Prepared, classify, UNKNOWN

MODES=('control','online','prepared')
LABELS=('summary','map','record',None)


def need(x):
    if not x:
        raise ValueError('inconsistent catalog study')


def database():
    db=sqlite3.connect(':memory:', isolation_level=None)
    db.executescript("""
        pragma temp_store=memory;
        create table source(k integer primary key, v integer);
        create table prior(k integer primary key, a integer);
        create table rules(k integer primary key, b integer);
        create table intake(k integer primary key, value integer);
        create table recorded(k integer primary key, a integer, b integer);
        create trigger final after insert on intake begin
          insert into recorded select new.k,prior.a,rules.b from prior
          join rules on rules.k=new.value where prior.k=new.k;
        end;
    """)
    db.executemany('insert into source values(?,?)',[(i,i) for i in range(24)])
    return db


def rename(v,rng):
    values=sorted(set(v))
    names=dict(zip(values,rng.sample(range(100,999),len(values))))
    return tuple(names[x] for x in v)


def cases(seed, style, kind):
    rng=Random(396000+seed)
    x=rng.sample(range(24),24)
    cat=tuple(i//12 for i in x)
    group=tuple(i//6 for i in x)
    if kind==0:
        u=[0 for i in x] if style else list(cat)
        v=list(cat) if style else [1 for i in x]
    elif kind==1:
        u=list(cat)
        v=[(i//6)%2 if not style or i<12 else 1-(i//6)%2 for i in x]
    elif kind==2:
        u=list(group) if not style else [i%6 for i in x]
        v=[i%6 if i<12 else 5-i%6 for i in x] if not style else [
           i//6 if i%2 else 3-i//6 for i in x]
    else:
        # Four combinations, but this split is not the reference four-group map.
        u=list(cat)
        v=[i%2 if not style else (i%6)//3 for i in x]
    return Program((1,1,1),1,cat,group,rename(u,rng),rename(v,rng))


def execute(db, program, mode, order):
    db.execute('delete from prior')
    db.execute('delete from rules')
    db.execute('delete from intake')
    db.execute('delete from recorded')
    origin=now()
    db.executemany('insert into prior values(?,?)',enumerate(program.prior))
    db.executemany('insert into rules values(?,?)',enumerate(program.current))
    enrolled=now()
    cached=Prepared(program) if mode=='prepared' else None
    prepared=now()
    events=[]
    inbox={}
    for k in order:
        accepted=now()
        if mode=='online':
            inbox[k]=classify(program)
        elif mode=='prepared':
            inbox[k]=cached.use(program,program.revision)
        arrival=now() if mode!='control' else None
        before=now()
        value,=db.execute('select v from source where k=?',(k,)).fetchone()
        db.execute('insert into intake values(?,?)',(k,value))
        events.append((k,accepted,arrival,before,inbox.get(k)))
    audit=tuple(db.execute('select k,a,b from recorded order by k'))
    return (origin,enrolled,prepared,events,audit)


def collect(n):
    rng=Random(396003)
    schedule=list(product(range(n),range(2),range(4)))
    rng.shuffle(schedule)
    db=database()
    rows=[]
    try:
        # Fill SQLite's statement cache without a measured read or a label comparison.
        db.execute('select v from source where k=?',(0,)).fetchone()
        for seed,style,kind in schedule:
            p=cases(seed,style,kind)
            order=rng.sample(range(24),24)
            modes=rng.sample(MODES,len(MODES))
            arms={name:execute(db,p,name,order) for name in modes}
            shadow=Prepared(p)
            other=cases(seed,style,(kind+1)%4)
            # Controlled replacements: a second real output, then loss of the notification.
            replaced=execute(db,other,'control',order)
            extra=(classify(p,True),classify(p._replace(prior=None)),shadow.use(p,2),
                   shadow.use(other,1),shadow.use(p,1))
            rows.append((seed,style,kind,p,arms,replaced,extra))
    finally:
        db.close()
    return rows


def truth(p,received):
    # Independent exhaustive equivalence check for all unordered pairs.
    need([v[0] for v in received]==list(range(24)))
    seen=[r[1:] for r in received]
    options=[]
    for lab,ref in zip(LABELS,(p.category,p.group,tuple(range(24)))):
        if all((seen[i]==seen[j])==(ref[i]==ref[j]) for i in range(24) for j in range(i)):
            options.append(lab)
    need(len(options)<=1)
    return options[0] if options else None


def score(rows):
    by=defaultdict(Counter)
    times=defaultdict(list)
    for seed,style,kind,p,arms,replaced,extra in rows:
        origin,_,_,ctrl,effects=arms['control']
        actual=truth(p,effects)
        post=truth(p,replaced[-1])
        need(actual==LABELS[kind] and post!=actual)
        need(tuple((a,b) for _,a,b in effects)==tuple(zip(p.prior,p.current)))
        base,lost,version,change,hidden=extra
        need(lost==version==change==UNKNOWN and hidden.retained==actual)
        # Compare with an optimistic product of the separate output counts.
        sizes=(len(set(p.category)),len(set(p.group)),24)
        upper=len(set(p.prior))*len(set(p.current))
        naive=LABELS[sizes.index(upper)] if upper in sizes else None
        for arm in ('prepared','online'):
            reg,enrolled,ready,record,trace=arms[arm]
            need(trace==effects and reg<=enrolled<=ready)
            times[arm+'_preparation'].append(ready-enrolled)
            for j,(x,y) in enumerate(zip(record,ctrl,strict=True)):
                key,start,arrival,before,pred=x
                i,c,_,stop,_=y
                need(i==key and ready<=start<=arrival<=before and origin<=c<=stop)
                need(pred.retained==actual and pred==hidden)
                timely=arrival-start<250000000 and arrival<before
                rel=timely and arrival-start<stop-c
                absolute=timely and arrival-reg<stop-origin
                strict=absolute and rel
                for title in (arm+'/all',arm+'/'+str(actual),arm+('/first' if not j else '/later')):
                    by[title].update(n=1,defined=int(actual is not None),
                        right=int(actual is not None and pred.retained==actual),
                        excluded=int(actual is None and pred.retained is not None),
                        own=int(timely),rel=int(rel),absolute=int(absolute),strict=int(strict),
                        strict_right=int(strict and actual is not None),
                        permitted=int('q0' in pred.possible),unique=int(len(pred.possible)==1))
                times[arm+'_arrival'].append(arrival-start)
                times[arm+'_from_registration'].append(arrival-reg)
                if not j:
                    times[arm+'_first_control'].append(stop-c)
                    times[arm+'_first_arrival'].append(arrival-start)
                if arm=='prepared':
                    times['control_window'].append(stop-c)
                    times['control_from_registration'].append(stop-origin)
        for label,inferred,target in [('current',base.retained,actual),('product',naive,actual),
                   ('joint',hidden.retained,actual),('missing',lost.retained,actual),
                   ('version',version.retained,actual),('notice',change.retained,post),
                   ('silent',hidden.retained,post)]:
            for title in (label+'/all',label+'/'+str(target)):
                by[title].update(n=1,right=int(inferred is not None and inferred==target),
                    wrong=int(inferred is not None and inferred!=target),
                    unknown=int(inferred is None))
    need(len(rows)==96)
    return dict(counts=dict(by),ns={name:dict(n=len(v),median=statistics.median(v),
                p95=sorted(v)[(95*len(v)+99)//100-1]) for name,v in times.items()})


def digest(x):
    return sha256(json.dumps(x,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def main():
    if sys.argv[1:]==['--smoke']:
        need(len(collect(1))==8)
        return
    need(not sys.argv[1:])
    path=HERE/'seal396c.json'
    target=HERE/'results396c.json'
    need(not path.exists() and not target.exists())
    program=subprocess.check_output(['git','rev-parse','HEAD'],cwd=HERE,text=True).strip()
    rows=collect(12)
    seal=dict(program=program,observations=digest(rows),groups=len(rows),
              forecasts=digest([r[-1] for r in rows]),
              applied=digest([r[4]['control'][-1] for r in rows]))
    print(json.dumps(seal),flush=True)
    for _ in range(1800):
        if path.exists():
            prior=subprocess.run(['git','show','HEAD:./seal396c.json'],cwd=HERE,capture_output=True)
            if prior.returncode==0 and json.loads(prior.stdout)==seal:
                break
        time.sleep(1)
    else:
        raise TimeoutError('no matching seal')
    need(digest(rows)==seal['observations'])
    result=score(rows)
    need(digest(rows)==seal['observations'])
    with target.open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**result),f,sort_keys=True,indent=1)
        f.write('\n')
    print(result['counts']['prepared/all'])


if __name__=='__main__':
    main()
