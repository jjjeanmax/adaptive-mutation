"""Versioned scope of a recursive catalogue, with independent leave-one-out totals."""
from collections import Counter, defaultdict
from contextlib import ExitStack, closing
import json
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture455 import require, commit, seal_digest, load
from phase_scope458b import estimate

MODES = ('scope','cancel_weights','update','stale','dropped','no_grant',
         'one_copy','common','reassigned','cancel','hidden')
RULES = ('size','list','initial','current')
LIMIT = 250_000_000
SCHEMA = """
create table edge(parent integer,child integer);
create table role(k integer primary key,g integer,obj integer,w integer);
create table chosen(k integer primary key,obj integer,w integer);
create table payload(obj integer primary key,v integer);
create table inbox(k integer primary key,obj integer,w integer,v integer);
create table journal(k integer primary key,obj integer,w integer,v integer);
create trigger log_copy after insert on inbox begin
    insert into journal values(new.k,new.obj,new.w,new.v);
end;
create table report(total integer);
create table destination(v integer);
"""
RESOLVE = """
with recursive tree(g) as (
    values (?) union select edge.child from tree join edge on tree.g=edge.parent
)
insert into chosen select k,obj,w from role join tree using(g)
"""
READ = """insert into inbox select k,obj,w,v from chosen join payload using(obj)"""


def specimen(rng, mode):
    a,b,c,d,x,root,l,r,n,other,job,newjob,v,v2,*keys = rng.sample(range(100,9999999),19)
    graph = [(root,l),(root,r),(l,n),(r,n),(n,l)]
    rng.shuffle(graph)
    value = rng.randrange(3,24000)
    base = (a,b,c,d)
    outside = (a,b,x,d)
    original = (a,b,c,d)
    alt = (a,b,x,d)
    result = []
    for side in range(2):
        desired = (base,outside)[side]
        if mode=='cancel_weights':
            desired = ((a,b,x,x),(a,x,x,b))[side]
        if mode=='hidden':
            desired = base
        if mode=='reassigned':
            desired = (outside,base)[side]
        previous = (outside,base)[side] if mode in ('update','stale') else desired
        final_grant = alt if mode=='reassigned' else original
        version = v2 if mode in ('update','stale') else v
        owner = newjob if mode=='reassigned' else job
        def roles(objects):
            return tuple(zip(keys,(l,r,n,n,other),(*objects,x),(1,1,1,-1,1),strict=True))
        result.append(dict(root=root,edges=graph,initial=(job,original),grant=(owner,final_grant),
                           old=(v,roles(previous)),current=(version,roles(desired)),
                           payload=tuple((i,value) for i in (*base,x)),
                           replacement=(x,c),keep=(mode!='hidden' or side==0)))
    return result


def expand(db, root, entry):
    version,roles = entry
    db.execute('delete from role')
    db.executemany('insert into role values(?,?,?,?)',roles)
    db.execute('delete from chosen')
    db.execute(RESOLVE,(root,))
    rows = tuple(db.execute('select k,obj,w from chosen order by k'))
    mirror = tuple(db.execute('select k,obj,w from chosen order by k'))
    require(len(rows)==4)
    return version,rows,mirror


def issuer(db, entry):
    job,allowed = entry
    db.execute('delete from mandate')
    db.executemany('insert into mandate values(?,?)',[(job,k) for k in allowed])
    return job,tuple(k for k, in db.execute('select obj from mandate where job=? order by obj',(job,)))


def copy_signal(mode,item,old,live):
    version,rows,mirror = live
    if mode=='stale':
        return old
    if mode=='dropped':
        return version,rows[:-1],mirror[:-1]
    if mode in ('one_copy','common'):
        x,c = item['replacement']
        swapped = tuple((k,c if obj==x else x if obj==c else obj,w) for k,obj,w in rows)
        return version,swapped,swapped if mode=='common' else mirror
    return live


def course(db,owner,item,mode,rule):
    for table in ('edge','payload','inbox','journal','report','destination'):
        db.execute('delete from '+table)
    db.executemany('insert into edge values(?,?)',item['edges'])
    db.executemany('insert into payload values(?,?)',item['payload'])
    start = now()
    initial = issuer(owner,item['initial'])
    old = expand(db,item['root'],item['old'])
    grant = None if mode=='no_grant' else initial
    first = copy_signal(mode,item,old,old)
    answer = None
    if rule=='initial':
        answer = estimate((initial[0],old[0],4,4),grant,first)
    early = now()
    active = issuer(owner,item['grant']) if mode=='reassigned' else initial
    if mode=='reassigned':
        grant = active
    live = expand(db,item['root'],item['current']) if mode in ('update','stale') else old
    observed = copy_signal(mode,item,old,live)
    key = None if mode=='cancel' else (active[0],live[0],len(active[1]),len(live[1]))
    current = now()
    if rule in ('current','list'):
        answer = estimate(key,grant,observed,weighted=rule=='current')
    elif rule=='size' and key and grant is not None:
        flag = len({v for _,v,_ in observed[1]})>len(grant[1])
        answer = ((1,) if flag else (),)*2
    at = early if rule=='initial' else now()
    read = now()
    if key is not None:
        db.execute(READ)
        db.execute('insert into report select sum(w*v) from inbox')
        db.execute('insert into destination select '+('total' if item['keep'] else '1')+' from report')
    end = now()
    journal = tuple(db.execute('select k,obj,w,v from journal order by k'))
    truth = tuple(k for k, in owner.execute('select obj from mandate order by obj'))
    total = db.execute('select total from report').fetchone()
    later = db.execute('select v from destination').fetchone()
    signal = (first,observed,grant,key)
    require(start<=current<=read<=end and start<=at<=read)
    return answer,signal,(journal,truth,total,later),tuple(t-start for t in (current,at,read,end))


def effect(db,outcome):
    journal,allowed,total,_ = outcome
    if total is None:
        require(not journal)
        return None
    require(len(journal)==4)
    db.execute('delete from replay')
    db.executemany('insert into replay values(?,?,?,?)',journal)
    require(db.execute('select sum(w*v) from replay').fetchone()==total)
    seen = tuple(k for k, in db.execute('select distinct obj from replay order by obj'))
    changed = []
    for k in seen:
        copy = db.execute('select coalesce(sum(w*v),0) from replay where obj<>?',(k,)).fetchone()
        if total!=copy:
            changed.append(k)
    return (tuple(k for k in seen if k not in allowed),
            tuple(k for k in changed if k not in allowed))


def capture(count):
    rng = Random(458021)
    plan = [(m,specimen(rng,m)) for m in MODES for _ in range(count)]
    rng.shuffle(plan)
    records,clocks = [],[]
    with ExitStack() as stack:
        db,owner,copy = [stack.enter_context(closing(sqlite3.connect(':memory:'))) for _ in range(3)]
        db.executescript(SCHEMA)
        owner.execute('create table mandate(job integer,obj integer primary key)')
        copy.execute('create table replay(k integer primary key,obj integer,w integer,v integer)')
        for mode,pair in plan:
            rng.shuffle(pair)
            samples,times = [],[]
            for item in pair:
                answers,stamps = {},{}
                outcomes,signals = [],[]
                order = [*RULES,'control']
                rng.shuffle(order)
                for method in order:
                    pred,signal,outcome,t = course(db,owner,item,mode,method)
                    answers[method] = pred
                    stamps[method] = t
                    outcomes.append(outcome)
                    signals.append(signal)
                require(len(set(outcomes))==len(set(signals))==1)
                reference = effect(copy,outcomes[0])
                samples.append((answers,reference,signals[0],outcomes[0],order))
                times.append(stamps)
            a,b = samples
            require(a[3][1:3]==b[3][1:3])
            if mode=='hidden':
                require(a[:3]==b[:3] and a[3][:3]==b[3][:3] and a[3][3]!=b[3][3])
            if mode=='cancel_weights':
                require(a[1][0]==b[1][0] and a[1][1]!=b[1][1])
            records.append((mode,samples))
            clocks.append(times)
    return records,clocks


def summary(values):
    s = sorted(values)
    return [s[(len(s)-1)//2],s[(95*len(s)-1)//100]]


def score(records,clocks):
    result = defaultdict(lambda:defaultdict(lambda:defaultdict(Counter)))
    times = defaultdict(lambda:defaultdict(lambda:defaultdict(list)))
    for (mode,samples),pair in zip(records,clocks,strict=True):
        for method in RULES:
            for index,label in enumerate(('read','effect')):
                stats = result[mode][method][label]
                exact = timely = True
                wrong = False
                for (answers,truth,_,_,_),stamps in zip(samples,pair,strict=True):
                    response = answers[method]
                    origin,at,read,end = stamps[method]
                    base,_,target,finish = stamps['control']
                    if truth is None:
                        stats.update(cancelled=1,retained=int(response is not None),
                                     withdrawn=int(response is None))
                        if not index:
                            times[mode][method]['closure'].append(end)
                        continue
                    if not index:
                        for k,v in (('answer',at),('read',read),('control_read',target),
                                    ('delta_read',read-target),('delta_end',end-finish)):
                            times[mode][method][k].append(v)
                    ok = response is not None and bool(response[index])==bool(truth[index])
                    error = response is not None and not ok
                    active = at < min(LIMIT,read,target) and at-origin < target-base
                    stats.update(n=1,positive=int(bool(truth[index])),h=int(ok),
                                 e=int(error),unknown=int(response is None),timely=int(ok and active),
                                 late=int(ok and not active),false_alarm=int(error and not truth[index]),
                                 missed=int(error and bool(truth[index])))
                    if method!='size':
                        stats['correct_set'] += int(response is not None and response[index]==truth[index])
                    exact &= ok
                    wrong |= error
                    timely &= ok and active
                if mode!='cancel':
                    stats.update(pairs=1,pair_exact=int(exact),pair_e=int(wrong),pair_timely=int(timely))
    return dict(results={k:{m:dict(c) for m,c in d.items()} for k,d in result.items()},
                clock_ns={k:{m:{z:summary(v) for z,v in c.items()} for m,c in d.items()}
                          for k,d in times.items()})


def check(data,count):
    require(set(data['results'])==set(MODES)==set(data['clock_ns']))
    for mode,cells in data['results'].items():
        require(set(cells)==set(RULES))
        for method,measure in cells.items():
            require(set(measure)=={'read','effect'})
            for t in measure.values():
                if mode=='cancel':
                    require(t['cancelled']==2*count==t['retained']+t['withdrawn'])
                    continue
                require(t['n']==2*count==t['h']+t['e']+t['unknown'] and t['pairs']==count)
                require(t['timely']+t['late']==t['h'] and t['e']==t['missed']+t['false_alarm'])
                require(max(0,t['h']-count)<=t['pair_exact']<=t['h']//2)
                require(max(0,t['timely']-count)<=t['pair_timely']<=t['timely']//2)
                require(t['pair_e']<=t['e']<=2*t['pair_e'])
                if method!='size':
                    require(t['correct_set']<=t['h'])
            for k,(median,p95) in data['clock_ns'][mode][method].items():
                require(median<=p95 and (k.startswith('delta') or median>=0))


def main():
    require(sys.argv[1:] in (['--collect'],['--smoke'],['--verify']))
    action = sys.argv[1]
    create = action=='--collect'
    path = HERE/'results458b.json'
    if create:
        require(not path.exists() and not (HERE/'seal458b.json').exists())
    count = 2 if action=='--smoke' else 64
    rows,clocks = capture(count)
    if action=='--smoke':
        check(score(rows,clocks),count)
        print('Technical check',len(rows),'pairs')
        return
    pins = [seal_digest(row) for row in rows]
    info = dict(pairs=count,modes=list(MODES),rules=list(RULES))
    seal = (commit(pins,dict(**info,clock=seal_digest(clocks)),'seal458b.json') if create
            else load('seal458b.json'))
    require(seal['blocks']==len(rows) and seal['observations']==seal_digest(pins)
            and all(seal[k]==v for k,v in info.items()))
    if create:
        require(seal['clock']==seal_digest(clocks))
    data = score(rows,clocks)
    check(data,count)
    if create:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(dict(seal=seal,**data),f,sort_keys=True,indent=1)
            f.write('\n')
    old = load(path.name)
    require(old['seal']==seal)
    check(old,count)
    for mode,group in data['results'].items():
        for method,m in group.items():
            for label,t in m.items():
                require(all(old['results'][mode][method][label][k]==v for k,v in t.items()
                            if k not in ('timely','late','pair_timely')))
        r = old['results'][mode]['current']['effect']
        print(mode,r)


if __name__=='__main__':
    main()
