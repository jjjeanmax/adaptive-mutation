"""Two possible responses per pin, two consumers. In-memory SQLite only."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import random
import statistics
import sys
from time import perf_counter_ns as now

HERE=Path(__file__).resolve().parent
LAB=HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path[:0]=[str(HERE),str(LAB)]
from capture400c import database
from capture400b import digest, require
from channel368 import commit
from phase_consumer_missing import View
from phase_pinned_partition import Catalogue, prepare, immediate, accept


def issue(db, cat, hidden, pin, switched, mode):
    v=cat.view
    db.executescript('delete from catalog;delete from reading;delete from stock;'
                     'delete from links;delete from active;')
    db.executemany('insert into stock values(?)',[(v,) for v in v.classes])
    db.executemany('insert into links values(?)',[(v,) for v in v.links])
    db.executemany('insert into catalog values(?,?)',hidden)
    db.execute('insert into active values(?)',(pin,))
    start=now()
    index=prepare(cat) if mode=='ready' else None
    prepared=now()
    db.execute('insert into jobs select ?,?,?,rev from active',v.key)
    if switched:
        db.execute('update active set rev=?',(switched,))
    entry,=db.execute('delete from jobs where serial=? returning worker,revision,serial,pin',
                      (v.key[2],)).fetchall()
    taken=now()
    if mode=='control':
        answer=None
    elif mode=='ready':
        answer=accept(index,entry)
    else:
        answer=immediate(cat,entry)
    delivered=now()
    serial,rev=entry[2:]
    before=now()
    db.execute('insert into reading select ?,code from catalog where k=?',(serial,rev))
    effect=db.execute("""select k,code,(select count(*) from stock),
                         (select count(*) from links),(select rev from active) from reading""").fetchone()
    return entry,answer,(start,prepared,taken,delivered,before),effect


def collect(blocks,seed):
    rng=random.Random(seed)
    db=database()
    db.executescript('alter table jobs add column pin;create table active(rev integer);')
    rows=[]
    for b in range(blocks):
        groups=rng.sample(range(1,10001),2)
        codes=tuple(4*g-d for g in groups for d in rng.sample(range(4),2))
        revs=rng.sample(range(10000,99999),4)
        for mask in rng.sample(range(64),64):
            classes=frozenset(v for j,v in enumerate(groups) if mask>>j&1)
            links=frozenset(v for j,v in enumerate(codes) if mask>>(j+2)&1)
            switch=(b+mask)%2
            alt=(b//2+mask)%2
            key=(b+1,1+64*b+mask, rng.randrange(100000,100000000))
            view=View(key,codes,classes,links)
            for name in rng.sample(('group','cross'),2):
                split=(0,0,1,1) if name=='group' else (0,1,0,1)
                parts=tuple((rev,tuple(c for j,c in enumerate(codes) if split[j]==i//2))
                            for i,rev in enumerate(revs))
                cat=Catalogue(view,parts)
                for pos,j in enumerate(rng.sample(range(4),4)):
                    slot=2*split[j]+alt
                    pin,other=revs[slot],revs[slot^2]
                    hidden=[(r,codes[j] if r==pin else p[0]) for r,p in parts]
                    order=rng.sample(('control','now','ready'),3)
                    runs={m:issue(db,cat,hidden,pin,other if switch else 0,m) for m in order}
                    entry=runs['control'][0]
                    prep=prepare(cat)
                    alternatives=dict(base=immediate(Catalogue(view,None),entry),
                        missing=accept(prep,(*key,None)),foreign=accept(prep,(*key[:2],key[2]+1,pin)),
                        wrong=accept(prep,(*key,other)),
                        current=accept(prep,(*key,runs['control'][-1][-1])))
                    rows.append((name,b,mask,pos,j,key,pin,other,switch,codes,order,runs,alternatives))
    db.close()
    return rows


def score(rows,blocks):
    totals=defaultdict(Counter)
    clock=defaultdict(list)
    copies=defaultdict(list)
    for name,b,mask,pos,j,key,pin,other,switch,codes,order,runs,alt in rows:
        record=runs['control']
        entry,_,(ts,_,ta,_,tr),effect=record
        require(entry==(*key,pin) and effect[:2]==(key[2],codes[j]),'actual key and code')
        require(effect[4]==(other if switch else pin),'active')
        stock=effect[2]-(mask&3).bit_count()
        link=effect[3]-(mask>>2).bit_count()
        require(stock in (0,1) and link in (0,1),'delta')
        k=stock+2*link
        truth=1<<k
        require(alt['missing']==alt['base'] and alt['foreign']==15,'fallback')
        require(runs['now'][1]==runs['ready'][1],'modes')
        require(alt['current']==(alt['wrong'] if switch else runs['now'][1]),'switch')
        copies[name,key,pin].append((runs['now'][1],truth))
        def add(group,value,timely=False):
            totals[name+'/'+group].update(n=1,exact=int(value==truth),
                excluded=int(not value&truth),width=value.bit_count(),
                timely=int(timely),good=int(timely and value==truth))
        for mode,value in alt.items():
            add(mode,value)
            add(mode+('/changed' if switch else '/same'),value)
        add('pinned',runs['now'][1])
        for mode in ('now','ready'):
            received,value,(start,prepared,taken,delivered,before),observed=runs[mode]
            require(entry==received and observed==effect,'conduct')
            require(start<=prepared<=taken<=delivered<=before,'clock')
            prefix=mode+'/'
            def fits(instant):
                return (instant<before and instant-start<=250_000_000 and
                        instant-start<tr-ts and instant-taken<tr-ta)
            for test,timely in [('strict',fits(delivered)),('instant',fits(taken)),
                    ('own',delivered<before and delivered-start<=250_000_000),
                    ('elapsed',delivered-start<tr-ts),('after',delivered-taken<tr-ta)]:
                add(prefix+test,value,timely)
            for group in ('effect'+str(k),'changed' if switch else 'same',
                    'first' if pos==0 else 'later',
                    'control_first' if order.index('control')<order.index(mode) else 'control_last'):
                add(prefix+group,value,fits(delivered))
            for field,dt in dict(prepare=prepared-start,bind=delivered-taken,
                    available=tr-ta,total=delivered-start,control=tr-ts,own=before-start).items():
                clock[name+'/'+prefix+field].append(dt)
    require(len(copies)==blocks*256,'paired count')
    for (name,key,pin),items in copies.items():
        (x,a),(y,b)=items
        require(x==y==a|b,'same observations')
        totals[name+'/pairs'].update(n=1,conflict=int(a!=b))
    for label in ('group','cross'):
        for method,expected in [('pinned',128 if label=='group' else 64),('base',16)]:
            v=totals[label+'/'+method]
            require(v['n']==blocks*256 and v['exact']==blocks*expected and not v['excluded'],'bound')
    return dict(groups=dict(totals),timing_ns={k:dict(n=len(v),median=statistics.median(v),
                p95=sorted(v)[(95*len(v)+99)//100-1]) for k,v in clock.items()})


def main():
    if sys.argv[1:]==['--smoke']:
        print(score(collect(1,707),1)['groups']['group/pinned'])
        return
    target=HERE/'results401c.json'
    require(not sys.argv[1:] and sys.version_info[:2]==(3,12),'command')
    require(not target.exists() and not (HERE/'seal401c.json').exists(),'existing')
    rows=collect(24,40103)
    seal=commit([digest(rows)],dict(cases=len(rows),
        predictions=digest([(r[-2]['ready'][1],r[-2]['now'][1],r[-1]) for r in rows]),
        outcomes=digest([r[-2]['control'][-1] for r in rows])),'seal401c.json')
    result=score(rows,24)
    with target.open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**result),f,sort_keys=True,indent=1)
        f.write('\n')
    print(result['groups']['group/ready/strict'])


if __name__=='__main__':
    main()
