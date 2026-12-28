"""Pair the original and streaming material collectors on the archived inputs only."""
from base64 import b64encode, b64decode
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
from statistics import median
import asyncio
import json
import sqlite3
import sys
import zlib

import score286 as s
from score286 import a, c
from capture286 import check, now, receive
from phase_request_history import key

HERE = a.HERE
LOCK = HERE/'pins287t.json'
RAW = HERE/'timing287t.json'
SUMMARY = HERE/'scores287t.json'
SEAL = """SELECT task,gen,
    (SELECT count(*) FROM wanted w WHERE w.task=o.task),
    (SELECT count(*) FROM done d WHERE d.task=o.task)
    FROM orders o"""
STREAM = """SELECT w.task, gen, 0, part, amount FROM wanted w JOIN orders USING(task)
    UNION ALL SELECT d.task, gen, 1, part, amount FROM done d JOIN orders USING(task)"""
FIELDS = ('activation','start','snapshot','end_parts','issued','checked','dispatch',
          'sent','received','begin','end','left','right','which','phases','revoked')


def pins():
    paths = (HERE/'PLAN287T.md', Path(__file__), HERE/'score286.py', HERE/'score285.py',
             HERE/'verify285.py', a.OBS, a.APP)
    return a.pins() | {p.name:c.a.c.digest(p) for p in paths}


def store(path, data, write=False):
    raw = json.dumps(data, sort_keys=True, separators=(',',':'), allow_nan=False)+'\n'
    if write:
        with path.open('xb') as f:
            f.write(raw.encode())
    check(path.read_text('utf8') == raw)
    return c.a.c.digest(path)


class Gather:
    """A closed snapshot. Both the four cardinalities and rows come from the DB."""
    def __init__(self, clients, seal):
        self.by_task = {w.scope.task:(i,w.scope.generation) for i,w in enumerate(clients)}
        self.count = {}
        self.parts = [{}, {}, {}, {}]
        check(len(self.by_task)==2)
        for task,gen,w,d in seal:
            check(task in self.by_task and self.by_task[task][1]==gen
                  and type(gen) is int and task not in self.count
                  and all(type(n) is int and 1<=n<=64 for n in (w,d)))
            self.count[task] = (w,d)
        check(self.count.keys()==self.by_task.keys())

    def add(self, task, gen, source, part, amount):
        check(task in self.by_task and type(gen) is int and type(source) is int
              and source in (0,1) and key(part) and type(amount) is int and amount>=0)
        i,expected = self.by_task[task]
        values = self.parts[2*source+i]
        check(gen==expected and part not in values and len(values)<self.count[task][source])
        values[part]=amount

    def finish(self, clients, q, first):
        for i,w in enumerate(clients):
            check(self.by_task[w.scope.task]==(i,w.scope.generation))
            check((len(self.parts[i]),len(self.parts[i+2]))==self.count[w.scope.task])
        # Do not bypass 286's independent type, wait, scope and source checks.
        stamp = now()
        return tuple(tuple(a.Parts(w.scope,q,w.slot,name,
                                   tuple(self.parts[2*k+i].items()),True,first,stamp)
                           for i,w in enumerate(clients))
                     for k,name in enumerate(('order','consumer')))


def incremental(db, clients, q):
    first=now()
    db.execute('BEGIN')
    try:
        g=Gather(clients,db.execute(SEAL))
        for row in db.execute(STREAM):
            g.add(*row)
        out=g.finish(clients,q,first)
        db.commit()
        return out
    except Exception:
        db.rollback()
        raise


def inputs(raw):
    scopes,q,view,orders,journal = raw
    return a.Observation(tuple(c.Scope(*z) for z in scopes),c.Call(*q),s.decode(view),
                         tuple(map(s.parts,orders)),tuple(map(s.parts,journal)))


async def restore(db, initial):
    # Populate the source tables before observation. No predicted side, current
    # SQL outcome, actual dispatch trace or future receipt enters the estimator.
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
        db.executemany('INSERT INTO wanted VALUES (?,?,?)',((task,*v) for v in order.pieces))
        db.executemany('INSERT INTO done VALUES (?,?,?)',((task,*v) for v in log.pieces))
    for local in initial.batch.copies:
        db.execute('INSERT INTO cache VALUES (?,?)',(local.slot,local.version))
    db.commit()
    waiters = [asyncio.create_task(w.work(db)) for w in clients]
    await asyncio.sleep(0)
    return clients,waiters


def collect(method,db,clients,tasks,q,start,model,prior):
    entry=now()
    scopes, batch=c.snapshot(db,q,clients,tasks,start)
    snap=now()
    if method:
        orders,journal=incremental(db,clients,q)
    else:
        orders=a.inventory(db,clients,q,'wanted','order')
        journal=a.inventory(db,clients,q,'done','consumer')
    record=a.Observation(scopes,q,batch,orders,journal)
    at=now()
    packet=model.prepare(at,q,prior,record=record)
    issued=now()
    check(packet is not None)
    return packet,record,(entry,snap,at,issued)


def same(obs, ref):
    check(obs.scopes==ref.scopes and obs.call==ref.call)
    check(obs.batch.scheduled==ref.batch.scheduled)
    for x,y in zip(obs.batch.requests,ref.batch.requests,strict=True):
        check(x.minimum==y.minimum and x.record.owner.rows==y.record.owner.rows and
              x.record.assignment.receipt==y.record.assignment.receipt and
              x.record.waiting.slot==y.record.waiting.slot)
    for a1,b1 in zip(obs.batch.copies,ref.batch.copies,strict=True):
        check(a1[:3]==b1[:3])
    for a1,b1 in zip(obs.orders+obs.journal,ref.orders+ref.journal,strict=True):
        check(a1[:4]==b1[:4] and sorted(a1.pieces)==sorted(b1.pieces))


async def trial(reader,sink,setup,method,n,initial,change):
    with closing(sqlite3.connect(':memory:')) as db:
        clients,tasks=await restore(db,initial)
        q=initial.call
        names=tuple(w.scope.task for w in clients)
        reader.send(n)
        left=receive(reader)
        model=a.MaterialEstimate(*setup)
        first,token,last=c.opened(model,q,0)
        prior=(c.Seen(token,q.before,last),)
        gen=initial.scopes[0].generation+int(change)
        sink.send((q.token,gen,names))
        check(receive(sink))
        revoked=0
        start=activation=now()
        if change:
            old=a.MaterialEstimate(*setup)
            old.estimate(first,c.Call(token,'line0','POST',q.service,c.prior.OPEN))
            old.close(c.Result(token,q.before,200,False),True,access_source=True,closed=last)
            stale,previous,_=collect(method,db,clients,tasks,q,start,old,prior)
            a.switch(db,clients)
            start=now()
            revoked=int(a.current(stale,q,tuple(w.scope for w in clients),start)==(None,63))
        pkt,record,times=collect(method,db,clients,tasks,q,start,model,prior)
        generations=dict(db.execute('SELECT task,gen FROM orders'))
        live=tuple(w.scope._replace(generation=generations[w.scope.task]) for w in clients)
        answer=a.current(pkt,q,live,now())
        checked=now()
        check(db.execute(a.DISPATCH).fetchone()[0])
        dispatch=now()
        reader.send(q.token)
        sent=now()
        sink.send((q.token,live[0].generation,*answer))
        reply,received=receive(sink)
        label,begin,end,value,right=receive(reader)
        check(reply==(q.token,gen,*answer) and label==q.token and value==n*(n+1)//2)
        model.close(c.Result(q.token,q.before,200,False),closed=now())
        check(not model.broken)
        clients[0].result.set_result(value)
        await asyncio.gather(*tasks)
        check(db.execute('SELECT count(*) FROM destination WHERE value=?',(value,)).fetchone()==(2,))
        if change:
            same(previous,initial)
        which=-1 if answer.task is None else names.index(answer.task)
        return record,(activation,*times,checked,dispatch,sent,received,begin,end,left,right,
                       which,answer.phases,revoked)


async def run(reader,sink,rows):
    setup=c.f.model()
    out=[]
    for row,(block,n,mode,side) in zip(rows,a.schedule(),strict=True):
        previous=row['previous']
        initial=inputs((previous or row)['observation'])
        results=[None,None]
        lead=(block+side+mode)%2
        for method in (lead,1-lead):
            record,line=await trial(reader,sink,setup,method,n,initial,previous is not None)
            same(record,inputs(row['observation']))
            results[method]=line
        out.append((lead,results))
    return out


def measure():
    check(not RAW.exists() and not SUMMARY.exists())
    stamp=pins()
    lock=store(LOCK,stamp)
    data,digest=s.load(a.OBS)
    check(digest==s.OBS and len(data['rows'])==768 and
          all(stamp[k]==v for k,v in data['pins'].items()))
    ctx=a.get_context('spawn')
    conns,procs=[],[]
    try:
        for target in (c.read_service,c.receiver):
            source,peer=ctx.Pipe()
            worker=ctx.Process(target=target,args=(peer,),daemon=True)
            worker.start()
            peer.close()
            conns.append(source)
            procs.append(worker)
            check(receive(source))
        values=asyncio.run(run(*conns,data['rows']))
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


def checks():
    from types import SimpleNamespace
    data,digest=s.load(a.OBS)
    check(digest==s.OBS)
    obs=inputs(data['rows'][0]['observation'])
    clients=[SimpleNamespace(scope=p.scope,slot=p.slot) for p in obs.orders]
    seal=[(w.scope.task,w.scope.generation,3,3) for w in clients]
    rows=[(p.scope.task,p.scope.generation,i,*v)
          for i,parts in enumerate((obs.orders,obs.journal)) for p in parts for v in p.pieces]
    def feed(live,lines):
        g=Gather(clients,live)
        for t in lines:
            g.add(*t)
        return g.finish(clients,obs.call,0)
    feed(seal,rows[::-1])
    for live,lines in [(seal[:1],rows),(seal,rows[:-1]),(seal,rows+[rows[0]]),
                       (seal,[('neighbor',*rows[0][1:])]+rows[1:]),
                       (seal,[(rows[0][0],2,*rows[0][2:])]+rows[1:]),
                       (seal,rows[1:]+[rows[1]])]:
        try:
            feed(live,lines)
        except ValueError:
            continue
        raise AssertionError('unsafe material')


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
    for (lead,arms),src,y,plan in zip(pairs,data['rows'],ledger['ledger'],a.schedule(),
                                      strict=True):
        block,n,mode,side=plan
        check((block,n,mode)==(y['block'],y['n'],y['mode']) and
              lead==(block+side+mode)%2 and len(arms)==2)
        expected=s.TRACES[tuple(y['trace'])]
        check((expected is None)==(mode in (4,5)))
        check(y['token']==src['observation'][1][0])
        target=-1 if expected is None else expected
        check(src['answer']==[None if expected is None else y['tasks'][expected],1])
        outcomes=[]
        for method,line in enumerate(arms):
            (start,entry,snap,parts,issued,checked,dispatch,sent,got,begin,end,
             left,right,which,phases,revoked)=line
            check(start<=entry<snap<=parts<issued<=checked<=dispatch<=sent<=got
                  and dispatch<=begin<end and min(left,right)>0)
            ok=which==target
            budget=min(left,right)
            passed=got-start<budget and got-start<=s.LIMIT_NS and got<end
            outcomes.append(passed)
            tally=dict(n=1,correct=int(ok),same=int(phases==src['answer'][1] and ok),
                       stale_withheld=revoked,required_rejections=int(mode==6),
                       q0=int(phases==1),strict_q0=int(phases==1 and passed),
                       unique=int(target!=-1),timely=int(ok and target!=-1 and passed),
                       within=int(got-start<=s.LIMIT_NS),before_end=int(got<end),
                       room_after_collect=int(parts-start<budget),
                       suffix_too_slow=int(got-parts>=budget),
                       transfer_too_slow=int(got-checked>=budget))
            intervals=dict(control=budget,total=got-start,revision=entry-start,
                           wait=snap-entry,material=parts-snap,estimate=issued-parts,
                           verify=checked-issued,dispatch=sent-checked,wire=got-sent,
                           suffix=got-parts)
            for tag in ('all',str(n),f'{n}/{mode}/{side}',f'{n}/rank{int(method!=lead)}'):
                key=f'{method}/{tag}'
                counts[key].update(tally)
                if '/' not in tag:
                    for k,v in intervals.items():
                        stamps[key][k].append(v)
        if expected is not None:
            counts[f'paired/{n}'][str(tuple(map(int,outcomes)))]+=1
    medians={k:{field:median(v) for field,v in times.items()} for k,times in stamps.items()}
    for method in (0,1):
        for size in a.SIZES:
            keys=[f'{method}/{size}/{mode}/{side}' for mode in (1,2,3,6) for side in (0,1)]
            check(all(counts[k]['n']==32 for k in keys))
            counts[f'{method}/{size}']['cells_passed']=sum(counts[k]['timely']>=26 for k in keys)
    return dict(raw=c.a.c.digest(RAW),pins=lock,counts=counts,medians_ns=medians,
                corporate=None,study='paired diagnostic, original vs streamed')


if __name__=='__main__':
    args=sys.argv[1:]
    check(args in ([],['--pin'],['--collect'],['--score']))
    checks()
    if args==['--pin']:
        print(store(LOCK,pins(),True))
    elif args==['--collect']:
        print(measure())
    else:
        print(store(SUMMARY,score(),args==['--score']))
