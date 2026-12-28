"""Paired benign numerical requests. Offline control runs after recording replies.

The SQL dispatcher works from its own actual demands, not a feature supplied
by the observer. The measurement channel gets no expected result or label.
"""
import asyncio
from contextlib import closing
from itertools import product
from pathlib import Path
from random import Random
import sqlite3
import sys

import capture283 as prior
from capture283 import (HERE, SIZES, a, check, f, now, get_context, book, query,
                        receive, store, opened, Call, Seen, Result, CATALOG, SQL)
from phase_consumer_dependency import Link, Snapshot
from phase_consumer_revision import (Owner, Scope, Evidence, Reserve, Assignment,
                                     Waiting, identify)
from phase_shared_read import (SharedReadEstimate, Batch, LocalCopy, Requirement,
                               initiator)

OBS = HERE/'observations285.zb64'
APP = HERE/'applications285.zb64'


def pins():
    paths = (HERE/'PLAN285.md', Path(__file__), a.LAB/'phase_shared_read.py')
    return prior.pins() | {p.name:a.c.digest(p) for p in paths}


def schedule():
    rng = Random(285)
    for block in range(32):
        pairs = list(product(SIZES, range(1,5)))
        rng.shuffle(pairs)
        for n, mode in pairs:
            sides = [0,1]
            rng.shuffle(sides)
            for side in sides:
                yield block,n,mode,side


def read_service(pipe):
    with pipe, closing(book(SIZES[0])) as small, closing(book(SIZES[1])) as large:
        tables = dict(zip(SIZES, (small,large)))
        pipe.send(True)
        while True:
            n = pipe.recv()
            if n is None:
                break
            db = tables[n]
            start,end,x = query(db)
            pipe.send(end-start)
            token = pipe.recv()
            begin,finish,value = query(db)
            left,right,y = query(db)
            check(x==y==value)
            pipe.send((token,begin,finish,value,right-left))


def receiver(pipe):
    """Separate passive recipient. A delayed forecast never defers the SQL."""
    with pipe:
        pipe.send(True)
        while True:
            pending = pipe.recv()
            if pending is None:
                break
            token,rev,tasks = pending
            pipe.send(True)
            reply = pipe.recv()
            check(reply[:2]==(token,rev) and (reply[2] is None or reply[2] in tasks)
                  and type(reply[3]) is int and 0<reply[3]<64)
            stamp = now()
            pipe.send((reply,stamp))


def rule(db):
    # The actual dispatcher can serve locally only if every active consumer
    # accepts its own cached revision and no schedule requires a new sample.
    sql = """SELECT task FROM demand WHERE active=1
             EXCEPT SELECT d.task FROM demand d JOIN cache c ON d.slot=c.slot
                    WHERE d.active=1 AND c.version>=d.minimum"""
    return db.execute('SELECT planned FROM clock').fetchone()[0] or (
        db.execute(sql).fetchone() is not None)


def checker(jobs):
    """Execute the dispatcher on the four populations after predictions seal."""
    out = []
    with closing(book(SIZES[0])) as small, closing(book(SIZES[1])) as large:
        tables = dict(zip(SIZES,(small,large)))
        for job in jobs:
            trace = []
            db = tables[job['n']]
            db.executescript('''DROP TABLE IF EXISTS demand; DROP TABLE IF EXISTS cache;
                DROP TABLE IF EXISTS clock;
                CREATE TABLE demand(task,slot,minimum,active);
                CREATE TABLE cache(slot,version);
                CREATE TABLE clock(planned);''')
            db.executemany('INSERT INTO demand VALUES (?,?,?,1)',job['demand'])
            db.executemany('INSERT INTO cache VALUES (?,?)',job['cache'])
            db.execute('INSERT INTO clock VALUES (?)',(job['planned'],))
            for enabled in ((),job['tasks'][:1],job['tasks'][1:],job['tasks']):
                db.execute('UPDATE demand SET active=0')
                db.executemany('UPDATE demand SET active=1 WHERE task=?',[(x,) for x in enabled])
                seen = []
                db.set_trace_callback(seen.append)
                try:
                    if rule(db):
                        value = db.execute(SQL).fetchone()[0]
                        check(value==job['total'])
                finally:
                    db.set_trace_callback(None)
                trace.append(seen.count(SQL))
                check(sum('FROM book' in x for x in seen)==trace[-1])
            out.append(dict(job, trace=trace))
    return out


class Client:
    def __init__(self, scope, slot, result):
        self.scope, self.slot, self.result = scope, slot, result

    async def work(self, db):
        amount = await self.result
        changed = db.execute('UPDATE destination SET value=? WHERE task=?',
                             (amount,self.scope.task))
        check(changed.rowcount==1)


def create(rng, mode, side, db):
    names = iter(format(x,'x') for x in rng.sample(range(1,1<<30),18))
    session,recipient,resource,future,token,start = (next(names) for _ in range(6))
    q = Call(token,start,'GET',0,CATALOG)
    # Both cache versions are assigned without looking at the task IDs.
    db.executescript('''CREATE TABLE demand(task PRIMARY KEY,slot,minimum,active);
        CREATE TABLE cache(slot PRIMARY KEY,version);
        CREATE TABLE clock(planned); CREATE TABLE destination(task PRIMARY KEY,value);
        CREATE TABLE updates(task,prior,actual);
        CREATE TRIGGER log AFTER UPDATE ON destination BEGIN
           INSERT INTO updates VALUES (old.task,old.value,new.value); END;
        CREATE TABLE orders(task PRIMARY KEY,reference,gen);
        CREATE TABLE slots(slot PRIMARY KEY,reference UNIQUE);''')
    db.execute('INSERT INTO clock VALUES (?)',(int(mode==4),))
    generation = 1
    version = rng.randrange(20,80)
    clients = []
    result = asyncio.get_running_loop().create_future()
    for i in range(2):
        task,attempt,slot,ref = [next(names) for _ in range(4)]
        s = Scope(session,task,attempt,resource,version,recipient,future,generation)
        clients.append(Client(s,slot,result))
        db.execute('INSERT INTO destination VALUES (?,0)',(task,))
        db.execute('INSERT INTO slots VALUES (?,?)',(slot,ref))
        db.execute('INSERT INTO orders VALUES (?,?,?)',(task,ref,generation))
        old = version-rng.randrange(2,7)
        db.execute('INSERT INTO cache VALUES (?,?)',(slot,old))
        strict = (i!=side if mode==2 else i==side) or mode==3
        minimum = old+rng.choice((1,2)) if strict else old-rng.choice((0,1,2))
        db.execute('INSERT INTO demand VALUES (?,?,?,1)',(task,slot,minimum))
    db.commit()
    return q,clients


def revise_order(db, clients):
    for c in clients:
        gap = db.execute('SELECT minimum-version FROM demand JOIN cache USING(slot)'
                         ' WHERE task=?',(c.scope.task,)).fetchone()[0]
        db.execute('UPDATE demand SET minimum=(SELECT version FROM cache WHERE slot=demand.slot)+?'
                   ' WHERE task=?',(-1 if gap>0 else 1,c.scope.task))
        db.execute('UPDATE orders SET gen=gen+1 WHERE task=?',(c.scope.task,))
        c.scope = c.scope._replace(generation=c.scope.generation+1)
    db.commit()


def snapshot(db, q, clients, waiters, issued):
    scopes = tuple(c.scope for c in clients)
    s = scopes[0]
    rows = tuple(Reserve(slot,ref,bool(full)) for slot,ref,full in db.execute(
        'SELECT s.slot,s.reference,k.value IS NOT NULL FROM slots s JOIN demand d '
        'ON s.slot=d.slot JOIN destination k ON k.task=d.task ORDER BY s.slot'))
    owner = Owner(s.session,s.resource,s.version,s.recipient,s.generation,now(),now(),True,rows)
    cache = dict(db.execute('SELECT slot,version FROM cache'))
    copies = tuple(LocalCopy(c.scope,c.slot,cache[c.slot],now()) for c in clients)
    req = []
    for c,t in zip(clients,waiters,strict=True):
        s = c.scope
        ref,gen,minimum = db.execute('SELECT reference,gen,minimum FROM orders '
            'JOIN demand USING(task) WHERE task=?',(s.task,)).fetchone()
        order = Assignment(s._replace(generation=gen),q,ref,issued,now())
        check(not t.done() and not c.result.done() and t._fut_waiter is c.result)
        link = Link(s.recipient,s.task,s.resource,s.version,s.future)
        # Both destinations have a nonempty numeric placeholder, not a result.
        stale = db.execute('SELECT value=0 FROM destination WHERE task=?',(s.task,)).fetchone()[0]
        wait = Waiting(s,q,c.slot,Snapshot(link,now(),bool(stale),now(),True,now(),True))
        req.append(Requirement(Evidence(owner,order,wait),minimum))
    planned = bool(db.execute('SELECT planned FROM clock').fetchone()[0])
    return scopes, Batch(tuple(req),copies,planned,now(),now())


def faults(scopes,q,at,batch):
    x,y = batch.requests
    owner,order,w = x.record
    def outcome(value):
        return initiator(scopes,q,at,(value,))
    def replace(item):
        return outcome(batch._replace(requests=(x._replace(record=item),y)))
    # Consistent false minimum versions, leaving all references intact.
    versions = {c.slot:c.version for c in batch.copies}
    def reverse(item):
        v = versions[item.record.waiting.slot]
        return item._replace(minimum=v+int(item.minimum<=v))
    wrong = (reverse(x),reverse(y))
    return dict(missing=initiator(scopes,q,at,()),
                duplicate=initiator(scopes,q,at,(batch,batch)),
                repeated=outcome(batch._replace(requests=(x,x))),
                neighbor=replace(x.record._replace(assignment=order._replace(
                    receipt=y.record.assignment.receipt))),
                version=replace(x.record._replace(owner=owner._replace(version=owner.version+1))),
                membership=replace(x.record._replace(waiting=w._replace(slot=y.record.waiting.slot))),
                stale=initiator(scopes,q,at+250_000_000,(batch,)),
                late=outcome(batch._replace(received=at)),
                missing_copy=outcome(batch._replace(copies=batch.copies[:1])),
                foreign_copy=outcome(batch._replace(copies=(batch.copies[0]._replace(
                    scope=scopes[1]),batch.copies[1]))),
                shared=outcome(batch._replace(requests=wrong)))


async def trial(reader, consumer, setup, rng, db, block, n, mode, side):
    q,workers = create(rng,mode,side,db)
    activation = now()
    tasks = [asyncio.create_task(c.work(db)) for c in workers]
    await asyncio.sleep(0)
    reader.send(n)
    first = receive(reader)
    estimator = SharedReadEstimate(*setup)
    opening = opened(estimator,q,0)
    prior_receipt = (Seen(opening[1],q.before,opening[2]),)
    # The counterfactual versions are not sent to the reader or recipient.
    prev = None
    if mode==2:
        prev = snapshot(db,q,workers,tasks,activation)
        revise_order(db,workers)
        activation = now()
    consumer.send((q.token,workers[0].scope.generation,tuple(c.scope.task for c in workers)))
    check(receive(consumer))
    check(rule(db))
    prepare = now()
    scopes,views = snapshot(db,q,workers,tasks,activation)
    rev = scopes[0].generation
    sent = now()
    reader.send(q.token)
    at = now()
    answer = estimator.shared(at,q,prior_receipt,scopes=scopes,inputs=(views,))
    issued = now()
    consumer.send((q.token,rev,*answer))
    delivered,received = receive(consumer)
    token,begin,end,value,last = receive(reader)
    check(delivered==(q.token,rev,*answer) and token==q.token)
    check(value==n*(n+1)//2)
    closed = now()
    estimator.close(Result(q.token,q.before,200,False),closed=closed)
    check(not estimator.broken)
    # Each coroutine is blocked on exactly the future fulfilled here.
    with db:
        db.execute('BEGIN IMMEDIATE')
        check(list(db.execute('SELECT DISTINCT gen FROM orders'))==[(rev,)])
        applied = now()
        workers[0].result.set_result(value)
        await asyncio.gather(*tasks)
    committed = now()
    updates = list(db.execute('SELECT task,prior,actual FROM updates'))
    demands = list(db.execute('SELECT task,slot,minimum FROM demand'))
    cache = list(db.execute('SELECT slot,version FROM cache'))
    planned = db.execute('SELECT planned FROM clock').fetchone()[0]
    ctrls = faults(scopes,q,at,views)
    if prev is not None:
        check(initiator(scopes,q,at,(prev[1],)) is None)
    old = [identify(s,q,at,(item.record,)) for s,item in zip(scopes,views.requests,strict=True)]
    key = dict(session=scopes[0].session,token=q.token,tasks=[s.task for s in scopes])
    data = dict(key,rev=rev,opening=opening,read=q,scopes=scopes,batch=views,previous=prev,
                activation=activation,prepare=prepare,sent=sent,at=at,issued=issued,
                received=received,closed=closed,answer=answer,delivered=delivered,
                begin=begin,end=end,controls=(first,last),old=old,faults=ctrls)
    outcome = dict(key,block=block,n=n,mode=mode,total=value,applied=applied,
                   committed=committed,updates=updates,demand=demands,cache=cache,planned=planned)
    return data,outcome


async def run(reader, consumer):
    rng = Random(28501)
    setup = f.model()
    observations,jobs = [],[]
    for args in schedule():
        with closing(sqlite3.connect(':memory:')) as db:
            row,work = await trial(reader,consumer,setup,rng,db,*args)
            observations.append(row)
            jobs.append(work)
    return observations,jobs


def measure():
    check(not OBS.exists() and not APP.exists())
    stamp = pins()
    ctx = get_context('spawn')
    connections = []
    workers = []
    try:
        for target in (read_service,receiver):
            sender,peer = ctx.Pipe()
            worker = ctx.Process(target=target,args=(peer,),daemon=True)
            worker.start()
            peer.close()
            connections.append(sender)
            workers.append(worker)
            check(receive(sender))
        rows,jobs = asyncio.run(run(*connections))
        check(pins()==stamp and len(rows)==len(jobs)==512)
        for connection in connections:
            connection.send(None)
        for worker in workers:
            worker.join(timeout=10)
            check(worker.exitcode==0)
    finally:
        for pipe in connections:
            pipe.close()
        for worker in workers:
            if worker.is_alive():
                worker.terminate()
                worker.join(timeout=10)
    digest = store(OBS,dict(pins=stamp,rows=rows,clock='perf_counter_ns',
                            sqlite=sqlite3.sqlite_version,python=list(sys.version_info[:3])))
    print(digest,store(APP,dict(observations=digest,ledger=checker(jobs))))


if __name__ == '__main__':
    check(sys.argv[1:]==['--measure'])
    measure()
