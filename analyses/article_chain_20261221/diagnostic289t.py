"""Paired numeric SQLite tasks. Incremental sealed inputs, final freshness check."""
from base64 import b64encode, b64decode
from collections import Counter, defaultdict
from contextlib import closing
from struct import Struct
from pathlib import Path
from statistics import median
import asyncio
import json
import sqlite3
import sys
import zlib

import diagnostic288t as base
import diagnostic287t as d
from diagnostic288t import serve, copy, accept
from diagnostic287t import HERE, a, c, check, now, receive, s, store

LOCK = HERE/'pins289t.json'
RAW = HERE/'timing289t.json'
SCORE = HERE/'scores289t.json'
FIELDS = base.FIELDS + ('first_input','source','feed','ready','old_first')
WIRE = Struct('!8sQbBQ')  # token, revision, owner (-1 / 0 / 1), mask, first input


def pins():
    paths=(HERE/'PLAN289T.md', Path(__file__), HERE/'audit289t.py')
    return base.pins() | {p.name:c.a.c.digest(p) for p in paths}


async def stream(db, initial):
    db.executescript(a.SCHEMA+"""
        CREATE TABLE demand(task PRIMARY KEY,slot,minimum,active);
        CREATE TABLE cache(slot PRIMARY KEY,version);
        CREATE TABLE clock(planned);
        CREATE TABLE destination(task PRIMARY KEY,value);
        CREATE TABLE orders(task PRIMARY KEY,reference,gen);
        CREATE TABLE slots(slot PRIMARY KEY,reference UNIQUE);
        """)
    db.execute('INSERT INTO clock VALUES (?)',(int(initial.batch.scheduled),))
    clients=[]
    future=asyncio.get_running_loop().create_future()
    sources=[]
    for scope,req,order,log in zip(initial.scopes,initial.batch.requests,initial.orders,
                                   initial.journal,strict=True):
        task=scope.task
        slot=req.record.waiting.slot
        ref=req.record.assignment.receipt
        clients.append(c.Client(scope,slot,future))
        db.execute('INSERT INTO destination VALUES (?,0)',(task,))
        db.execute('INSERT INTO slots VALUES (?,?)',(slot,ref))
        db.execute('INSERT INTO orders VALUES (?,?,?)',(task,ref,scope.generation))
        db.execute('INSERT INTO enabled VALUES (?)',(task,))
        db.execute('INSERT INTO demand VALUES (?,?,?,1)',(task,slot,req.minimum))
        sources.append((order,log))
    for local in initial.batch.copies:
        db.execute('INSERT INTO cache VALUES (?,?)',(local.slot,local.version))
    db.commit()
    waiters = [asyncio.create_task(w.work(db)) for w in clients]
    await asyncio.sleep(0)
    # Independent cardinality per committed stream, followed by every contribution.
    # Neither the application ledger nor a previous answer is available here.
    opened=now()
    seal=[(w.scope.task,w.scope.generation,len(order.pieces),len(log.pieces))
          for w,(order,log) in zip(clients,sources,strict=True)]
    pending=d.Gather(clients,seal)
    for i,w in enumerate(clients):
        for kind,table in enumerate(('wanted','done')):
            src=sources[i][kind]
            check(src.scope==w.scope and src.call==initial.call and src.slot==w.slot
                  and src.complete is True and src.source==('order','consumer')[kind])
            for part,amount in src.pieces:
                db.execute('INSERT INTO '+table+' VALUES (?,?,?)',(w.scope.task,part,amount))
                pending.add(w.scope.task,w.scope.generation,kind,part,amount)
    db.commit()
    check(set(seal)==set(db.execute(d.SEAL)))
    return clients,waiters,pending,opened



def unpack(frame,pending,live,at):
    token,gen,owner,mask,first=WIRE.unpack(frame)
    check(owner in (-1,0,1) and 0<first<at<=first+s.LIMIT_NS)
    reply=(token.rstrip(b'\0').decode('ascii'),gen,None if owner==-1 else pending[1][owner],mask)
    check(accept(pending,reply,live))
    return reply


def receiver(pipe,revision):
    with pipe:
        pipe.send(True)
        while True:
            pending=pipe.recv()
            if pending is None:
                break
            pipe.send(True)
            if len(pending)==2:
                # Identical path to 288T for reference replies.
                reply=pipe.recv()
                with revision.get_lock():
                    live=revision.value
                    check(accept(pending,reply,live))
                    stamp=now()
            else:
                frame=pipe.recv_bytes()
                with revision.get_lock():
                    live=revision.value
                    reply=unpack(frame,pending[:2],live,now())
                    stamp=now()
                    check(stamp<=WIRE.unpack(frame)[-1]+s.LIMIT_NS)
            pipe.send((reply,stamp,live))


def final(db,clients,tasks,q,packet,changes):
    # The only database writer is this coroutine. There is no await before send.
    if changes!=db.total_changes or db.in_transaction or len(clients)!=len(tasks):
        return None
    live=tuple(w.scope for w in clients)
    versions=dict(db.execute('SELECT task,gen FROM orders'))
    if len(versions)!=2:
        return None
    for w,t in zip(clients,tasks,strict=True):
        if (w.scope.generation!=versions.get(w.scope.task) or t.done()
                or w.result.done() or t._fut_waiter is not w.result):
            return None
    answer=a.current(packet,q,live,now())
    return None if answer==(None,63) else answer


def seal(db,clients,tasks,pending,q,opened,setup):
    model=a.MaterialEstimate(*setup)
    first,token,last=c.opened(model,q,0)
    prior=(c.Seen(token,q.before,last),)
    entry=now()
    scopes,batch=c.snapshot(db,q,clients,tasks,opened)
    snap=now()
    orders,journal=pending.finish(clients,q,opened)
    record=a.Observation(scopes,q,batch,orders,journal)
    at=now()
    packet=model.prepare(at,q,prior,record=record)
    issued=now()
    check(packet is not None)
    return model,packet,record,(entry,snap,at,issued),prior,(first,token,last)

async def trial(reader,sink,revision,setup,n,initial,change):
    first_input=now()
    with closing(sqlite3.connect(':memory:')) as db:
        clients,tasks,pending,source=await stream(db,initial)
        feed=now()
        q=initial.call
        model,packet,record,times,prior,opened=seal(db,clients,tasks,pending,q,source,setup)
        changes=db.total_changes
        del pending
        names=tuple(w.scope.task for w in clients)
        token=q.token.encode('ascii')
        check(0<len(token)<=8 and b'\0' not in token)
        gen,=db.execute('SELECT DISTINCT gen FROM orders').fetchone()
        ready=now()
        revision.value=gen
        reader.send((n,q.token,True,copy(db)))
        left=receive(reader)
        sink.send((q.token,names,True))
        check(receive(sink))
        revoked=0
        old_first=packet.first
        start=active=now()
        if change:
            previous=record
            with revision.get_lock():
                a.switch(db,clients)
                gen,=db.execute('SELECT DISTINCT gen FROM orders').fetchone()
                revision.value=gen
            active=now()
            revoked=int(a.current(packet,q,tuple(w.scope for w in clients),active)==(None,63))
            check(revoked and final(db,clients,tasks,q,packet,changes) is None)
        notified=now()
        reader.send((q.token,gen,copy(db) if change else None))
        if change:
            # Drop the old decision, re-read only the current generation. Neither
            # activation nor end-to-end clock is reset. Old response never sent.
            model=a.MaterialEstimate(*setup)
            first,prev,last=opened
            model.estimate(first,c.Call(prev,'line0','POST',q.service,c.prior.OPEN))
            model.close(c.Result(prev,q.before,200,False),True,access_source=True,closed=last)
            packet,record,times=d.collect(1,db,clients,tasks,q,active,model,prior)
            changes=db.total_changes
        answer=final(db,clients,tasks,q,packet,changes)
        verified=now()
        check(answer is not None)
        owner=-1 if answer.task is None else names.index(answer.task)
        frame=WIRE.pack(token,gen,owner,answer.phases,source)
        send=now()
        sink.send_bytes(frame)
        reply,received,received_gen=receive(sink)
        label,remote,begin,end,value,right,read_gen,dispatched=receive(reader)
        check(reply==(q.token,gen,*answer) and label==q.token and value==n*(n+1)//2)
        check(read_gen==gen==received_gen and copy(db)==dispatched and remote is not None)
        demand,admit=remote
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
                       received_gen,committed,first_input,source,feed,ready,old_first)


async def run(reader,sink,revision,rows):
    setup=c.f.model()
    out=[]
    for row,(block,n,mode,side) in zip(rows,a.schedule(),strict=True):
        previous=row['previous']
        initial=d.inputs((previous or row)['observation'])
        results=[None]*2
        order=(0,1) if (block+mode+side)%2==0 else (1,0)
        for method in order:
            if method:
                record,line=await trial(reader,sink,revision,setup,n,initial,previous is not None)
            else:
                first_input=now()
                record,line=await base.trial(reader,sink,revision,setup,2,n,initial,previous is not None)
                line=(*line,first_input,0,0,0,0)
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


async def extra_controls():
    initial=d.inputs(s.load(a.OBS)[0]['rows'][0]['observation'])
    q=initial.call
    with closing(sqlite3.connect(':memory:')) as db:
        clients,tasks,pending,source=await stream(db,initial)
        setup=c.f.model()
        model,pkt,_,_,_,_=seal(db,clients,tasks,pending,q,source,setup)
        check(final(db,clients,tasks,q,pkt,db.total_changes)==pkt.value)
        check(final(db,clients,tasks,q._replace(token='foreign'),pkt,db.total_changes) is None)
        check(final(db,clients,tasks,q,pkt._replace(first=0),db.total_changes) is None)
        before=db.total_changes
        db.execute('DELETE FROM wanted')
        db.commit()
        check(final(db,clients,tasks,q,pkt,before) is None)
        clients[0].result.set_result(42)
        await asyncio.gather(*tasks)
        check(final(db,clients,tasks,q,pkt,db.total_changes) is None)


def controls():
    base.controls()
    pending=('x',('l','r'))
    pack=lambda t=b'x',g=1,w=0,m=1,f=1: WIRE.pack(t,g,w,m,f)
    check(unpack(pack(),pending,1,2)==('x',1,'l',1))
    for bad in (pack(b'y'),pack(g=2),pack(w=2),pack(w=-2),pack(m=0),pack(m=64),pack(f=5)):
        try:
            unpack(bad,pending,1,3)
        except ValueError:
            continue
        raise AssertionError('unsafe compact packet')
    try:
        unpack(pack(),pending,1,s.LIMIT_NS+2)
    except ValueError:
        pass
    else:
        raise AssertionError('late packet')
    asyncio.run(extra_controls())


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
              tuple(order)==((0,1) if (block+mode+side)%2==0 else (1,0)) and len(arms)==2)
        expected=s.TRACES[tuple(y['trace'])]
        check((expected is None)==(mode in (4,5)))
        check(y['token']==src['observation'][1][0])
        target=-1 if expected is None else expected
        check(src['answer']==[None if expected is None else y['tasks'][expected],1])
        outcomes=[]
        for method,line in enumerate(arms):
            (start,active,entry,snap,parts,issued,checked,sent,got,demand,admit,notified,begin,end,
             left,right,which,phases,revoked,gen,read_gen,sink_gen,committed,
             first_input,source,feed,ready,old_first)=line
            check(first_input<start<=active<=notified<=demand<admit<=begin<end<committed
                  and entry<snap<=parts<issued<=checked<=sent<=got<committed
                  and min(left,right)>0 and gen==read_gen==sink_gen==1+int(mode==6))
            check(active<=notified<=checked and revoked==int(mode==6))
            if method:
                check(first_input<source==old_first<feed<ready<start and got-source<=s.LIMIT_NS)
                check((notified<=entry) if mode==6 else (feed<=entry<issued<=ready))
            else:
                check(source==feed==ready==old_first==0 and notified<=entry)
            ok=which==target
            budget=min(left,right)
            passed=got-start<budget and got-start<=s.LIMIT_NS and got<end
            full=got-first_input<budget and got-first_input<=s.LIMIT_NS and got<end
            outcomes.append(passed)
            tally=dict(n=1,correct=int(ok),same=int(phases==src['answer'][1] and ok),
                       stale_withheld=revoked,required_rejections=int(mode==6),
                       q0=int(phases==1),strict_q0=int(phases==1 and passed),
                       unique=int(target!=-1),timely=int(ok and target!=-1 and passed),
                       within=int(got-start<=s.LIMIT_NS),before_end=int(got<end),
                       within_controls=int(got-start<budget),
                       overlaps=int(max(entry,begin)<min(issued,end)),
                       overlaps_model=int(max(parts,begin)<min(issued,end)),
                       all_input_timely=int(ok and target!=-1 and full),
                       source_timely=int(ok and target!=-1 and passed and got-(source or start)<budget))
            intervals=dict(control=budget,total=got-start,revision=active-start,
                           wait=snap-entry,material=parts-snap,estimate=issued-parts,
                           verify=checked-max(issued,notified),dispatch=admit-demand,wire=got-sent,
                           from_setup=got-first_input,setup=start-first_input,tail=got-checked,
                           delay=begin-start,read=end-begin,slack=end-got)
            if method:
                intervals.update(prepare=ready-source,feed=feed-source,preload=start-ready,
                                 from_input=got-source)
            for tag in ('all',str(n),f'{n}/{mode}/{side}',f'{n}/rank{order.index(method)}',
                        f'{n}/revised{revoked}'):
                key=f'{method}/{tag}'
                counts[key].update(tally)
                if '/' not in tag or 'revised' in tag:
                    for k,v in intervals.items():
                        stamps[key][k].append(v)
        if expected is not None:
            counts[f'joint/{n}'][''.join(map(str,map(int,outcomes)))]+=1
    medians={k:{field:median(v) for field,v in times.items()} for k,times in stamps.items()}
    for method in range(2):
        for size in a.SIZES:
            keys=[f'{method}/{size}/{mode}/{side}' for mode in (1,2,3,6) for side in (0,1)]
            check(all(counts[k]['n']==32 for k in keys))
            counts[f'{method}/{size}']['cells_passed']=sum(counts[k]['timely']>=26 for k in keys)
    return dict(raw=c.a.c.digest(RAW),pins=lock,counts=counts,medians_ns=medians,
                corporate=None,study='paired incremental local numeric preparation')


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
