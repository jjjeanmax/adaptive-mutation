"""Local read-only observer. SQLite numerical jobs with two concurrent consumers.

Run with CPython 3.12. The subprocess never receives predictions or outcome
labels. The two outstanding coroutine instances perform their own updates.
"""
import asyncio
from contextlib import closing
from itertools import product
from multiprocessing import get_context
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now
from capture282 import HERE, a, check, f, SQL, verify_or_write
from phase_request_arrival import Call, Result, Seen
from phase_request_handler_history import CATALOG, OPEN
from phase_consumer_dependency import Link, Snapshot
from phase_consumer_revision import (Assignment, ConsumerEstimate, Evidence,
                                     Owner, Reserve, Scope, Waiting, identify)

DEST = HERE/'observations283.zb64'
OUTCOMES = HERE/'applications283.zb64'
PLAN = 'e24fe1240d9d573588944d9dbfb37d263da278f733b6caa959e8a93e1e732ffa'
SIZES = (4096,65536)


def pins():
    plan = HERE/'PLAN283.md'
    check(a.c.digest(plan)==PLAN)
    paths = (plan,Path(__file__),HERE/'capture282.py',HERE/'model222.json',HERE/'format262.json',
             *(a.LAB/p for p in ('phase_consumer_revision.py','phase_consumer_dependency.py',
                                  'phase_resource_cause.py','phase_request_dispatch_evidence.py')))
    _,rules = f.model()
    return {p.name:a.c.digest(p) for p in paths} | {
        'rules':a.pin(repr(sorted(rules.items())).encode()),
        'implementation':a.pin(b''.join(
            p.name.encode()+a.c.digest(p).encode() for p in sorted(a.LAB.glob('phase_request_*.py'))))}


def store(path,doc):
    from base64 import b64encode
    from zlib import compress
    import json
    raw = json.dumps(doc,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
    with path.open('xb') as out:
        out.write(b64encode(compress(raw,9))+b'\n')
    return a.c.digest(path)


def book(n):
    db = sqlite3.connect(':memory:')
    db.execute('CREATE TABLE book(x INTEGER NOT NULL)')
    db.executemany('INSERT INTO book VALUES (?)',((i,) for i in range(1,n+1)))
    db.commit()
    return db


def query(db):
    begin = now()
    value = db.execute(SQL).fetchone()[0]
    return begin,now(),value


def reader(pipe):
    with pipe,closing(book(SIZES[0])) as small,closing(book(SIZES[1])) as large:
        tables = dict(zip(SIZES,(small,large)))
        pipe.send(now())
        while True:
            n = pipe.recv()
            if n is None:
                return
            db = tables[n]
            start,end,x = query(db)
            pipe.send((end-start,x))
            token = pipe.recv()
            begin,finish,value = query(db)
            pipe.send((token,begin,finish,value))
            left,right,x = query(db)
            pipe.send((right-left,x))


def receive(pipe):
    check(pipe.poll(10))
    return pipe.recv()


def setup_store(db,slots,equal):
    db.executescript("""
    CREATE TABLE revision(generation INTEGER);
    INSERT INTO revision VALUES(0);
    CREATE TABLE slot(id TEXT PRIMARY KEY, rev INTEGER, val INTEGER);
    CREATE TABLE reservation(id TEXT PRIMARY KEY, ref TEXT UNIQUE, gen INTEGER);
    CREATE TABLE journal(id TEXT, generation INTEGER, prior INTEGER, result INTEGER,
                         old_version INTEGER, new_version INTEGER);
    CREATE TRIGGER monitor AFTER UPDATE ON slot BEGIN
      INSERT INTO journal VALUES (new.id,(SELECT gen FROM reservation WHERE id=new.id),
                                  old.val,new.val,old.rev,new.rev);
    END;
    CREATE TABLE attribution(id TEXT PRIMARY KEY, operation TEXT, generation INTEGER);
    CREATE TABLE balances(operation TEXT PRIMARY KEY, val INTEGER);
    CREATE TABLE lists(operation TEXT PRIMARY KEY, val INTEGER);
    """)
    db.executemany('INSERT INTO slot VALUES (?,1,?)',[(slots[0],0),(slots[1],0 if equal else None)])
    db.commit()


class Continuation:
    def __init__(self,scope,call):
        self.scope = scope
        self.call = call
        self.result = asyncio.get_running_loop().create_future()
        self.slot = None

    async def consume(self,db,first_slot,target):
        # Both outstanding requests follow a real discrepancy. Rebinding
        # can only proceed while the replacement still needs a recalculation.
        self.mismatch = db.execute('SELECT val FROM slot WHERE id=?',(self.slot,)).fetchone()[0]!=target
        check(self.mismatch)
        self.compared = now()
        value = await self.result
        started = now()
        row = self.slot
        gen = self.scope.generation
        token = self.call.token
        # The very same conditional update for both rows. A SQLite trigger
        # records what actually changed, independently of any classification.
        with db:
            changed = db.execute("""UPDATE slot SET val=?,rev=rev+1
                 WHERE id=? AND rev=? AND EXISTS
                  (SELECT 1 FROM reservation WHERE id=slot.id AND gen=?)""",
                 (value,row,self.scope.version,gen))
            check(changed.rowcount==1)
            db.execute('INSERT INTO attribution VALUES(?,?,?)',(row,token,gen))
            # The downstream store is private to the consumer and adjudicator.
            if row==first_slot:
                db.execute('INSERT INTO balances VALUES (?,?)',(token,value))
            else:
                db.execute('INSERT INTO lists VALUES (?,?)',(token,value))
        return started,now()

    def observation(self,task):
        s = self.scope
        check(not task.done() and task._fut_waiter is self.result and not self.result.done())
        link = Link(s.recipient,s.task,s.resource,s.version,s.future)
        wait = Snapshot(link,self.compared,self.mismatch,now(),True,now(),True)
        return Waiting(s,self.call,self.slot,wait)


def issue(db,issuer,consumers,slots,refs,generation,shift):
    """Replace both issuer entries for the same recipient and resource."""
    with db,issuer:
        db.execute('UPDATE revision SET generation=?',(generation,))
        db.execute('DELETE FROM reservation')
        issuer.execute('DELETE FROM orders')
        db.executemany('INSERT INTO reservation VALUES(?,?,?)',
                       [(slot,ref,generation) for slot,ref in zip(slots,refs,strict=True)])
        for k,worker in enumerate(consumers):
            worker.scope = worker.scope._replace(generation=generation)
            index = (k+shift+generation-1)%2
            worker.slot = slots[index]
            issuer.execute('INSERT INTO orders VALUES(?,?,?,?,?)',
                           (worker.scope.task,worker.call.token,refs[index],generation,now()))


def sample(db,issuer,consumer,async_task):
    s,q = consumer.scope,consumer.call
    receipt,gen,issued = issuer.execute(
        'SELECT ref,gen,issued FROM orders WHERE task=? AND operation=?',(s.task,q.token)).fetchone()
    assignment = Assignment(s._replace(generation=gen),q,receipt,issued,now())
    w = consumer.observation(async_task)
    cells = db.execute("""SELECT slot.id,ref,slot.val IS NOT NULL,gen,rev
                        FROM slot JOIN reservation USING(id) ORDER BY slot.id""").fetchall()
    stamp = now()
    check(len(cells)==2 and len({r[3:] for r in cells})==1)
    rows = tuple(Reserve(index,ref,bool(full)) for index,ref,full,_,_ in cells)
    owner = Owner(s.session,s.resource,cells[0][4],s.recipient,cells[0][3],stamp,now(),True,rows)
    return Evidence(owner,assignment,w)


def schedule():
    rng = Random(283)
    for block in range(32):
        pairs = list(product(SIZES,range(1,5)))
        rng.shuffle(pairs)
        for n,condition in pairs:
            yield block,n,condition


def adjudication(db):
    return [list(db.execute(sql)) for sql in (
        'SELECT * FROM journal ORDER BY id','SELECT * FROM attribution ORDER BY id',
        'SELECT * FROM balances','SELECT * FROM lists')]


def opened(model,q,k):
    token = f'initial{k}'
    at = now()
    model.estimate(at,Call(token,f'line{k}','POST',q.service,OPEN))
    end = now()
    model.close(Result(token,q.before,200,False),True,access_source=True,closed=end)
    check(not model.broken)
    return at,token,end


def current(db,c):
    return c.scope._replace(generation=db.execute('SELECT generation FROM revision').fetchone()[0])


async def pair(db,issuer,pipe,setup,n,condition,rng):
    def names(size):
        return [format(x,'x') for x in rng.sample(range(1,1<<30),size)]
    slots,refs = names(2),names(2)
    shift = rng.randrange(2)
    session,recipient,resource = names(3)
    target = n*(n+1)//2
    setup_store(db,slots,condition==4)
    issuer.execute('CREATE TABLE orders(task TEXT PRIMARY KEY, operation TEXT,ref TEXT,gen INTEGER,issued INTEGER)')
    workers = []
    for _ in range(2):
        task,attempt,future,token,before = names(5)
        scope = Scope(session,task,attempt,resource,1,recipient,future,1)
        workers.append(Continuation(scope,Call(token,before,'GET',0,CATALOG)))
    issue(db,issuer,workers,slots,refs,1,shift)
    tasks = [asyncio.create_task(w.consume(db,slots[0],target)) for w in workers]
    await asyncio.sleep(0)
    old = [sample(db,issuer,w,t) for w,t in zip(workers,tasks,strict=True)]
    if condition==2:
        issue(db,issuer,workers,slots,names(2),2,shift)
    outputs = []
    values = []
    model = ConsumerEstimate(*setup)
    for k,(w,t) in enumerate(zip(workers,tasks,strict=True)):
        pipe.send(n)
        first,x = receive(pipe)
        check(x==target)
        q = w.call
        opening = opened(model,q,k)
        receipt = (Seen(opening[1],q.before,opening[2]),)
        preparing = now()
        e = sample(db,issuer,w,t)
        scope = current(db,w)
        start = now()
        pipe.send(q.token)
        at = now()
        forecast = model.observe(at,q,receipt,scope=scope,evidence=(e,),require_revision=True)
        delivered = now()
        token,begin,end,value = receive(pipe)
        last,x = receive(pipe)
        check(token==q.token and value==x==target)
        close = now()
        model.close(Result(q.token,q.before,200,False),closed=close)
        check(not model.broken)
        values.append(value)
        outputs.append(dict(opening=opening,read=q,scope=scope,old=old[k],event=e,prepare=preparing,
                            start=start,at=at,forecast=forecast,delivered=delivered,
                            begin=begin,end=end,controls=(first,last),closed=close))
    if condition==3:
        issue(db,issuer,workers,slots,names(2),2,shift)
    for w,t,o in zip(workers,tasks,outputs,strict=True):
        e = sample(db,issuer,w,t)
        scope = current(db,w)
        at = now()
        o['refresh'] = (scope,e,at,identify(scope,w.call,at,(e,)),now())
    release = now()
    for w,value in zip(workers,values,strict=True):
        w.result.set_result(value)
    resumed = await asyncio.gather(*tasks)
    return outputs,(release,resumed,adjudication(db))


async def run(pipe):
    setup = f.model()
    observations,truth = [],[]
    rng = Random(28311)
    for block,n,condition in schedule():
        with closing(sqlite3.connect(':memory:')) as db,closing(sqlite3.connect(':memory:')) as issuer:
            rows,applied = await pair(db,issuer,pipe,setup,n,condition,rng)
        observations.append(rows)
        truth.append((block,n,condition,applied))
    return observations,truth


def measure():
    check(not DEST.exists() and not OUTCOMES.exists())
    stamp = pins()
    ctx = get_context('spawn')
    parent,child = ctx.Pipe()
    worker = ctx.Process(target=reader,args=(child,),daemon=True)
    worker.start()
    child.close()
    try:
        receive(parent)
        rows,applied = asyncio.run(run(parent))
        parent.send(None)
        worker.join(timeout=10)
        check(worker.exitcode==0 and pins()==stamp and len(rows)==len(applied)==256)
    finally:
        parent.close()
        if worker.is_alive():
            worker.terminate()
            worker.join(timeout=10)
    digest = store(DEST,dict(pins=stamp,observations=rows,
                            sqlite=sqlite3.sqlite_version,python=list(sys.version_info[:3])))
    print(digest,store(OUTCOMES,dict(observations=digest,ledger=applied)))


if __name__ == '__main__':
    check(sys.argv[1:]==['--measure'])
    measure()
