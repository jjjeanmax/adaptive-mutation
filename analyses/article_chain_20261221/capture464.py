"""Two concurrent synthetic tasks. No network, disk database, or external inputs."""
from collections import Counter, defaultdict
from contextlib import closing
from itertools import product
from pathlib import Path
from queue import SimpleQueue
from random import Random
import json
import sqlite3
import sys
from threading import Event, Thread
from time import perf_counter_ns as now

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture463b import train, commit, seal_digest, require, load
from phase_projection462 import Prior
from phase_confluence464 import Job, joint, classify, choose, RULES

CASES=('join','split','version','cancel','switch','hidden','missing','outage')
PREFIX=(('GOC',()),('GOCCC',()),('GOOCCC',(1,)),('GCCOOCCC',(1,2,3)),
        ('GOCCC',(1,)),('GOOC',(1,)))
LIMIT=250_000_000
BLOCKS=8
SQL="""
create table accepted(lane integer primary key,dest integer,rev integer,amount integer);
create table log(dest integer,rev integer,total integer);
create trigger checked after insert on accepted begin
    insert into log
    select a.dest,a.rev,a.amount-b.amount
    from accepted a join accepted b on a.dest=b.dest and a.rev=b.rev
    where a.lane=0 and b.lane=1;
end;
"""


def enroll(present,to,other):
    with closing(sqlite3.connect(':memory:')) as db:
        db.executescript(SQL)
        db.executemany('insert into accepted values(?,?,?,?)',
                       [(0,to,0,175),(1,to if present else other,0,88)])
        return frozenset(z[0] for z in db.execute('select dest from log'))


def assign(kind,to,other):
    first=Job(to,1)
    second=Job(other if kind=='split' else to,2 if kind=='version' else 1,kind=='cancel')
    actual=(first,second)
    earlier=(first,Job(other,1)) if kind in ('switch','hidden') else actual
    seen=earlier if kind=='hidden' else actual
    if kind=='missing':
        earlier=seen=(first,None)
    if kind=='outage':
        earlier=seen=(None,None)
    return actual,earlier,seen


def prepare(retained,h):
    p=Prior(retained)
    seq,deny=PREFIX[h]
    for pos,op in enumerate(seq+'HJ'):
        p.begin(op)
        p.finish(401 if pos in deny else 200)
    return p.estimate(),p.prepare()


def jobs(blocks):
    rng=Random(46401)
    for block in range(blocks):
        names=list(product(CASES,range(len(PREFIX)),range(2)))
        rng.shuffle(names)
        for kind,h,present in names:
            to,other=rng.sample(range(100,9900),2)
            x,y,r,s=rng.sample(range(1000,8001),4)
            data=((x,y),(r,s))
            order=list(product((0,5),RULES))
            rng.shuffle(order)
            yield (block,kind,h,present),to,other,data,order


def service(lane,inbox,out):
    with closing(sqlite3.connect(':memory:')) as db:
        db.execute('create table src(rev integer primary key,x integer,y integer)')
        query=('select x+y from src where rev=?','select y from src where rev=?')[lane]
        while True:
            work=inbox.get()
            if work is None:
                return
            try:
                if work[0]=='load':
                    db.executemany('insert or replace into src values(?,?,?)',
                                   [(i,x,y) for i,(x,y) in enumerate(work[1],1)])
                    out.put(lane)
                    continue
                _,job,gate,hold=work
                require(gate.wait(3))
                if job.cancelled or (lane==1 and hold[0]):
                    out.put((lane,None,None))
                    continue
                t=now()
                v=db.execute(query,(job.revision,)).fetchone()[0]
                out.put((lane,t,(lane,job.to,job.revision,v)))
            except BaseException as e:
                out.put(e)
                return


def attempt(queues,out,sink,rule,actual,features):
    sink.execute('delete from accepted')
    sink.execute('delete from log')
    gate=Event()
    hold=[False]
    start=now()
    for i,job in enumerate(actual):
        queues[i].put(('work',job,gate,hold))
    if rule=='open':
        mask=33
    else:
        mask,hold[0]=choose(rule,*features)
    issued=now()
    gate.set()
    read=[]
    for i in range(2):
        result=out.get(timeout=4)
        if isinstance(result,BaseException):
            raise result
        lane,t,record=result
        if t is not None:
            read.append(t)
            sink.execute('insert into accepted values(?,?,?,?)',record)
    done=now()
    rows=sink.execute('select * from accepted order by lane').fetchall()
    got=sink.execute('select * from log').fetchall()
    require(len(read)==len(rows)>0 and min(read)>=issued and len(got)<=1)
    return (mask,hold[0],rows,got),(issued-start,min(read)-start,done-start)


def capture(blocks):
    retained=train()
    queues=[SimpleQueue(),SimpleQueue()]
    out=SimpleQueue()
    workers=[Thread(target=service,args=(i,q,out),daemon=True) for i,q in enumerate(queues)]
    for w in workers:
        w.start()
    results,pins,clocks=[],[],[]
    try:
        with closing(sqlite3.connect(':memory:')) as sink,closing(sqlite3.connect(':memory:')) as fast:
            sink.executescript(SQL)
            fast.execute('create table src(x integer,y integer)')
            for key,to,other,data,order in jobs(blocks):
                block,kind,h,present=key
                history=enroll(present,to,other)
                real,early,seen=assign(kind,to,other)
                prior,flags=prepare(retained,h)
                features=(prior,flags,classify(joint(early)),seen,None if kind=='outage' else history)
                for q in queues:
                    q.put(('load',data))
                require({out.get(timeout=4),out.get(timeout=4)}=={0,1})
                fast.execute('delete from src')
                fast.execute('insert into src values(?,?)',data[0])
                items=[]
                for label,rule in order:
                    t=now()
                    begin=now()
                    fast.execute('select x+y from src').fetchone()
                    answer,times=attempt(queues,out,sink,rule,real,features)
                    items.append((label,rule,answer))
                    clocks.append((*times,begin-t))
                results.append(items)
                pins.append(seal_digest((key,to,other,data,items)))
    finally:
        for q in queues:
            q.put(None)
        for w in workers:
            w.join(timeout=4)
            require(not w.is_alive())
    return results,pins,clocks


def score(records,pins,clocks,blocks):
    totals,paired=defaultdict(Counter),defaultdict(Counter)
    clock=iter(clocks)
    for (key,to,other,data,order),items,pin in zip(jobs(blocks),records,pins,strict=True):
        require(pin==seal_digest((key,to,other,data,items)))
        block,kind,h,present=key
        require(order==[(q,r) for q,r,z in items])
        runs={(q,r):(z,next(clock)) for q,r,z in items}
        for q,r in order:
            (mask,held,rows,got),(issued,t,done,immediate)=runs[q,r]
            (base,_,original,expected),(_,start,finish,_)=runs[q,'open']
            x,y=data[0]
            second=(1,other if kind=='split' else to,2 if kind=='version' else 1,
                    data[1][1] if kind=='version' else y)
            require(original==[(0,to,1,x+y)]+([] if kind=='cancel' else [second]))
            require(expected==([] if kind in ('version','cancel','split') else [(to,1,x)]))
            require(rows==(original[:1] if held else original) and got==([] if held else expected))
            require(runs[5-q,r][0]==runs[q,r][0])
            require(0<=issued<=t<=done and mask in (1,32,33))
            useful=rows==original
            hit=mask==1<<q
            bad=not mask&(1<<q)
            timely=issued<min(LIMIT,t,start) and max(done,finish)<LIMIT
            flags=dict(n=1,h=int(hit),e=int(bad),within=int(hit and issued<min(LIMIT,t) and done<LIMIT),
                       strict=int(hit and timely),instant=int(hit and timely and issued<immediate),
                       possible=int(bool(expected)),exact=int(bool(got)),
                       reached=int(bool(got) and done<LIMIT),loss=int(not useful),
                       lost_deadline=int(finish<LIMIT and (not useful or done>=LIMIT)),
                       kept=int(useful and done<LIMIT),hold=int(held),late=int(done>=LIMIT),
                       withheld=int(bool(expected) and not got),
                       technical=int(mask==(32 if expected else 1)),
                       technical_time=int(mask==(32 if expected else 1) and timely))
            groups=['all',kind,'past'+str(present),'h'+str(h),'block'+str(block)]
            if (q==5 and kind=='join' and not present or
                q==0 and (kind=='split' or kind=='join' and present)):
                groups.append('selected')
            for g in groups:
                totals[f'{g}/{r}/q{q}'].update(flags)
            if r=='phase':
                (pm,ph,pr,pg),_=runs[q,'plain']
                for g in ('all','block'+str(block)):
                    paired[f'{g}/q{q}'].update(n=1,actions=int(ph!=held),
                          extra=int(bool(pg) and not got),fewer=int(bool(got) and not pg),
                          new_loss=int(not useful and original==pr),saved=int(useful and original!=pr))
    require(next(clock,None) is None)
    delay={}
    for i,k in enumerate(('decision','read','done','immediate')):
        z=sorted(row[i] for row in clocks)
        delay[k]=[len(z),z[0],z[(len(z)-1)//2],z[-1]]
    return dict(by=totals,paired=paired,delay=delay)


def audit(doc,blocks):
    rows=doc['by']
    for k,t in rows.items():
        g,r,q=k.split('/')
        require(t['n']=={'all':96*blocks,'selected':(18 if q=='q0' else 6)*blocks,
                     'past0':48*blocks,'past1':48*blocks}.get(g,96 if g.startswith('block') else
                                                               16*blocks if g.startswith('h') and g!='hidden'
                                                               else 12*blocks))
        require(t['instant']<=t['strict']<=t['within']<=t['h']<=t['n']-t['e'])
        require(t['exact']+t['withheld']==t['possible']<=t['n'])
        require(t['technical_time']<=t['technical']<=t['n'])
        if g=='all':
            require(t['possible']==60*blocks)
            for field,n in t.items():
                require(n==sum(rows[f'{s}/{r}/{q}'][field] for s in CASES))
            opposite=rows[f'all/{r}/'+('q5' if q=='q0' else 'q0')]
            require(t['h']==opposite['e'] and t['withheld']==opposite['withheld'])
            require(t['withheld']<=opposite['loss'])
    for q in (0,5):
        row=doc['paired'][f'all/q{q}']
        require(row['n']==96*blocks)
        require(row['extra']-row['fewer']==rows[f'all/phase/q{q}']['withheld']-rows[f'all/plain/q{q}']['withheld'])
        require(row['new_loss']-row['saved']==rows[f'all/phase/q{q}']['loss']-rows[f'all/plain/q{q}']['loss'])


def main():
    require(sys.argv[1:] in (['--collect'],['--smoke'],['--audit'],['--verify']))
    mode=sys.argv[1]
    result=HERE/'results464.json'
    if mode=='--audit':
        doc=load(result.name)
        require(doc['seal']==load('seal464.json'))
        audit(doc,BLOCKS)
        return
    create=mode=='--collect'
    smoke=mode=='--smoke'
    if create:
        require(not result.exists() and not (HERE/'seal464.json').exists())
    blocks=1 if smoke else BLOCKS
    records,pins,clocks=capture(blocks)
    if smoke:
        audit(score(records,pins,clocks,blocks),blocks)
        print('technical block checked')
        return
    meta=dict(clock=seal_digest(clocks),cycles=blocks,rules=list(RULES),trials=len(clocks))
    seal=commit(pins,meta,'seal464.json') if create else load('seal464.json')
    require(seal['blocks']==len(records)==96*blocks and seal['observations']==seal_digest(pins))
    require(seal['trials']==len(clocks)==len(records)*2*len(RULES))
    require(not create or seal['clock']==meta['clock'])
    doc=dict(seal=seal,**score(records,pins,clocks,blocks))
    audit(doc,blocks)
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    old=load(result.name)
    audit(old,blocks)
    require(doc['seal']==old['seal'] and doc['paired']==old['paired'])
    for k,v in doc['by'].items():
        require(all(v[f]==old['by'][k][f] for f in ('n','h','e','possible','exact','loss',
                                                     'hold','withheld','technical')))
    print(doc['paired']['all/q5'])


if __name__=='__main__':
    main()
