"""Local paired SQL dispatch timings. Only numeric workload and offline inputs."""
from base64 import b64encode, b64decode
from collections import Counter, defaultdict
from contextlib import closing
from itertools import permutations
from pathlib import Path
from statistics import median
import asyncio
import json
import sqlite3
import sys
import zlib

import diagnostic287t as d
from diagnostic287t import HERE, a, c, check, now, receive, s, store

LOCK = HERE/'pins288t.json'
RAW = HERE/'timing288t.json'
SCORE = HERE/'scores288t.json'
PERMS = tuple(permutations(range(3)))
FIELDS = ('activation','active','entry','snapshot','parts','prepared','verified','send','received',
          'demand','admit','notified','begin','end','left','right','which','phases','revoked',
          'generation','read_gen','received_gen','committed')


def pins():
    paths = (HERE/'PLAN288T.md', Path(__file__), HERE/'audit288t.py')
    return d.pins() | {p.name:c.a.c.digest(p) for p in paths}


def copy(db):
    return tuple(tuple(db.execute(sql)) for sql in (
        'SELECT * FROM wanted ORDER BY task,part','SELECT * FROM done ORDER BY task,part',
        'SELECT * FROM enabled ORDER BY task','SELECT * FROM clock',
        'SELECT task,gen FROM orders ORDER BY task'))


def install(db, snapshot):
    for table,values,n in zip(('wanted','done','enabled','clock','orders'),snapshot,
                              (3,3,1,1,2),strict=True):
        db.execute('DELETE FROM '+table)
        db.executemany('INSERT INTO '+table+' VALUES ('+','.join(['?']*n)+')',values)
    db.commit()


def decide(db):
    start=now()
    check(db.execute(a.DISPATCH).fetchone()[0]==1)
    return start,now()


def serve(pipe):
    with pipe, closing(c.book(a.SIZES[0])) as small, closing(c.book(a.SIZES[1])) as large:
        tables = dict(zip(a.SIZES,(small,large)))
        for db in tables.values():
            db.executescript(a.SCHEMA+'CREATE TABLE clock(planned); CREATE TABLE orders(task,gen);')
        pipe.send(True)
        while True:
            pending=pipe.recv()
            if pending is None:
                break
            n,token,independent,original=pending
            db=tables[n]
            install(db,original)
            l0,l1,x=c.query(db)
            pipe.send(l1-l0)
            call,revision,delta=pipe.recv()
            check(call==token)
            if delta is not None:
                install(db,delta)
            versions,=db.execute('SELECT DISTINCT gen FROM orders')
            check(versions==(revision,))
            stamp=decide(db) if independent else None
            b,e,value=c.query(db)
            r0,r1,y=c.query(db)
            check(x==y==value)
            pipe.send((call,stamp,b,e,value,r1-r0,versions[0],copy(db)))


def accept(pending, reply, live):
    token,names=pending
    return (len(reply)==4 and reply[:2]==(token,live) and type(reply[1]) is int
            and (reply[2] is None or reply[2] in names)
            and type(reply[3]) is int and 0<reply[3]<64)


def receiver(pipe,revision):
    with pipe:
        pipe.send(True)
        while True:
            pending=pipe.recv()
            if pending is None:
                break
            pipe.send(True)
            reply=pipe.recv()
            with revision.get_lock():
                live=revision.value
                check(accept(pending,reply,live))
                stamp=now()
            pipe.send((reply,stamp,live))


async def trial(reader,sink,revision,setup,method,n,initial,change):
    with closing(sqlite3.connect(':memory:')) as db:
        clients,tasks=await d.restore(db,initial)
        q=initial.call
        names=tuple(w.scope.task for w in clients)
        gen,=db.execute('SELECT DISTINCT gen FROM orders').fetchone()
        revision.value=gen
        reader.send((n,q.token,method==2,copy(db)))
        left=receive(reader)
        model=a.MaterialEstimate(*setup)
        first,token,last=c.opened(model,q,0)
        prior=(c.Seen(token,q.before,last),)
        sink.send((q.token,names))
        check(receive(sink))
        revoked=0
        start=active=now()
        if change:
            old=a.MaterialEstimate(*setup)
            old.estimate(first,c.Call(token,'line0','POST',q.service,c.prior.OPEN))
            old.close(c.Result(token,q.before,200,False),True,access_source=True,closed=last)
            stale,previous,_=d.collect(0,db,clients,tasks,q,start,old,prior)
            with revision.get_lock():
                a.switch(db,clients)
                gen,=db.execute('SELECT DISTINCT gen FROM orders').fetchone()
                revision.value=gen
            active=now()
            revoked=int(a.current(stale,q,tuple(w.scope for w in clients),active)==(None,63))
        if method:
            local=decide(db) if method==1 else None
            notified=now()
            reader.send((q.token,gen,copy(db) if change else None))
        pkt,record,times=d.collect(0,db,clients,tasks,q,active,model,prior)
        generations=dict(db.execute('SELECT task,gen FROM orders'))
        live=tuple(w.scope._replace(generation=generations[w.scope.task]) for w in clients)
        answer=a.current(pkt,q,live,now())
        verified=now()
        if not method:
            local=decide(db)
            notified=now()
            reader.send((q.token,gen,copy(db) if change else None))
        send=now()
        sink.send((q.token,live[0].generation,*answer))
        reply,received,received_gen=receive(sink)
        label,remote,begin,end,value,right,read_gen,dispatched=receive(reader)
        check(reply==(q.token,gen,*answer) and label==q.token and value==n*(n+1)//2)
        check(read_gen==gen==received_gen and copy(db)==dispatched and
              (remote is None)==(method!=2))
        demand,admit=remote if method==2 else local
        model.close(c.Result(q.token,q.before,200,False),closed=now())
        check(not model.broken)
        with db:
            db.execute('BEGIN IMMEDIATE')
            check(list(db.execute('SELECT DISTINCT gen FROM orders'))==[(gen,)])
            clients[0].result.set_result(value)
            await asyncio.gather(*tasks)
        committed=now()
        check(db.execute('SELECT count(*) FROM destination WHERE value=?',(value,)).fetchone()==(2,))
        if change:
            d.same(previous,initial)
        which=-1 if answer.task is None else names.index(answer.task)
        return record,(start,active,*times,verified,send,received,demand,admit,notified,
                       begin,end,left,right,which,answer.phases,revoked,gen,read_gen,
                       received_gen,committed)


async def run(reader,sink,revision,rows):
    setup=c.f.model()
    out=[]
    for row,(block,n,mode,side) in zip(rows,a.schedule(),strict=True):
        previous=row['previous']
        initial=d.inputs((previous or row)['observation'])
        results=[None]*3
        order=PERMS[(block+mode+3*side)%6]
        for method in order:
            record,line=await trial(reader,sink,revision,setup,method,n,initial,previous is not None)
            d.same(record,d.inputs(row['observation']))
            results[method]=line
        out.append((order,results))
    return out


def measure():
    check(not RAW.exists() and not SCORE.exists())
    stamp=pins()
    lock=store(LOCK,stamp)
    data,digest=s.load(a.OBS)
    check(digest==s.OBS and len(data['rows'])==768 and
          all(stamp[k]==v for k,v in data['pins'].items()))
    ctx=a.get_context('spawn')
    revision=ctx.Value('q',0)
    conns,procs=[],[]
    try:
        for target,extra in ((serve,()),(receiver,(revision,))):
            source,peer=ctx.Pipe()
            worker=ctx.Process(target=target,args=(peer,*extra),daemon=True)
            worker.start()
            peer.close()
            conns.append(source)
            procs.append(worker)
            check(receive(source))
        values=asyncio.run(run(*conns,revision,data['rows']))
        for conn in conns:
            conn.send(None)
        for proc in procs:
            proc.join(10)
            check(proc.exitcode==0)
    finally:
        for conn in conns:
            conn.close()
        for proc in procs:
            if proc.is_alive():
                proc.terminate()
                proc.join(10)
    check(pins()==stamp and len(values)==768)
    payload=json.dumps(values,separators=(',',':')).encode()
    return store(RAW,dict(pins=lock,fields=FIELDS,clock='perf_counter_ns',
        rows=b64encode(zlib.compress(payload,9)).decode(),python=list(sys.version_info[:3]),
        sqlite=sqlite3.sqlite_version),True)


def controls():
    d.checks()
    pend=('x',('left','right'))
    for t,rev,owner,mask,expected in [('x',4,None,1,True),('x',4,'right',1,True),
            ('x',3,'left',1,False),('x',4,'other',1,False),('q',4,'left',1,False),
            ('x',4,'left',64,False),('x',4,'left',0,False)]:
        check(accept(pend,(t,rev,owner,mask),4) is expected)
    with closing(sqlite3.connect(':memory:')) as db:
        db.executescript(a.SCHEMA+'CREATE TABLE clock(planned); CREATE TABLE orders(task,gen);')
        snap=((('x',0,9),),(('x',0,9),),(('x',),),((0,),),(('x',1),))
        install(db,snap)
        check(copy(db)==snap and not db.execute(a.DISPATCH).fetchone()[0])
        alternate=(snap[0],(),*snap[2:])
        install(db,alternate)
        check(copy(db)==alternate)
        decide(db)


def score():
    lock=store(LOCK,pins())
    raw=json.loads(RAW.read_bytes())
    check(raw['pins']==lock and raw['fields']==list(FIELDS))
    pairs=json.loads(zlib.decompress(b64decode(raw['rows'],validate=True)))
    data,h=s.load(a.OBS)
    ledger,k=s.load(a.APP)
    check(h==s.OBS and k==s.APP and ledger['observations']==h and len(pairs)==768)
    counts=defaultdict(Counter)
    stamps=defaultdict(lambda:defaultdict(list))
    for (order,arms),src,y,plan in zip(pairs,data['rows'],ledger['ledger'],a.schedule(),
                                       strict=True):
        block,n,mode,side=plan
        check((block,n,mode)==(y['block'],y['n'],y['mode']) and
              tuple(order)==PERMS[(block+mode+3*side)%6] and len(arms)==3)
        expected=s.TRACES[tuple(y['trace'])]
        check((expected is None)==(mode in (4,5)))
        check(y['token']==src['observation'][1][0])
        target=-1 if expected is None else expected
        check(src['answer']==[None if expected is None else y['tasks'][expected],1])
        outcomes=[]
        for method,line in enumerate(arms):
            (start,active,entry,snap,parts,issued,checked,sent,got,demand,admit,notified,begin,end,
             left,right,which,phases,revoked,gen,read_gen,sink_gen,committed)=line
            check(start<=active<=entry<snap<=parts<issued<=checked<=sent<=got<committed
                  and active<=demand<admit<=begin<end<committed and min(left,right)>0
                  and notified<=begin and gen==read_gen==sink_gen==1+int(mode==6))
            check((checked<=demand and admit<=notified<=sent) if method==0 else
                  (admit<=notified<=entry) if method==1 else
                  (active<=notified<=entry and notified<=demand))
            ok=which==target
            budget=min(left,right)
            passed=got-start<budget and got-start<=s.LIMIT_NS and got<end
            outcomes.append(passed)
            tally=dict(n=1,correct=int(ok),same=int(phases==src['answer'][1] and ok),
                       stale_withheld=revoked,required_rejections=int(mode==6),
                       q0=int(phases==1),strict_q0=int(phases==1 and passed),
                       unique=int(target!=-1),timely=int(ok and target!=-1 and passed),
                       within=int(got-start<=s.LIMIT_NS),before_end=int(got<end),
                       within_controls=int(got-start<budget),
                       overlaps=int(max(entry,begin)<min(issued,end)),
                       overlaps_model=int(max(parts,begin)<min(issued,end)),
                       budget_gone_at_inputs=int(parts-start>=budget),
                       model_alone_too_late=int(issued-parts>=budget),
                       tail_alone_too_late=int(got-checked>=budget),
                       both_ends_too_late=int(parts-start+got-issued>=budget))
            intervals=dict(control=budget,total=got-start,revision=active-start,
                           wait=snap-entry,material=parts-snap,estimate=issued-parts,
                           verify=checked-issued,dispatch=admit-demand,wire=got-sent,
                           before_inputs=parts-start,tail=got-checked,delay=begin-start,
                           read=end-begin,slack=end-got)
            for tag in ('all',str(n),f'{n}/{mode}/{side}',f'{n}/rank{order.index(method)}'):
                key=f'{method}/{tag}'
                counts[key].update(tally)
                if '/' not in tag:
                    for k,v in intervals.items():
                        stamps[key][k].append(v)
        if expected is not None:
            counts[f'joint/{n}'][''.join(map(str,map(int,outcomes)))]+=1
    medians={k:{field:median(v) for field,v in times.items()} for k,times in stamps.items()}
    for method in range(3):
        for size in a.SIZES:
            keys=[f'{method}/{size}/{mode}/{side}' for mode in (1,2,3,6) for side in (0,1)]
            check(all(counts[k]['n']==32 for k in keys))
            counts[f'{method}/{size}']['cells_passed']=sum(counts[k]['timely']>=26 for k in keys)
    return dict(raw=c.a.c.digest(RAW),pins=lock,counts=counts,medians_ns=medians,
                corporate=None,study='local paired dispatch order')


if __name__=='__main__':
    args=sys.argv[1:]
    check(args in ([],['--pin'],['--collect'],['--score']))
    controls()
    if args==['--pin']:
        print(store(LOCK,pins(),True))
    elif args==['--collect']:
        print(measure())
    else:
        print(store(SCORE,score(),args==['--score']))
