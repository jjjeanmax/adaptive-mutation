"""Two live continuations under a generation-specific numerical comparison.

The local issuer is locked across the pair's final checks and both updates.
The reader is a separate process. Predictions never control the workloads.
"""
import asyncio
from contextlib import closing
from itertools import product
from pathlib import Path
from random import Random
import sqlite3
import sys
import capture283 as c
from capture283 import (HERE, a, check, f, now, Scope, Call, Seen, Result, CATALOG,
                        issue, SIZES, opened, current, sample, receive, adjudication)
from phase_continuation_use import BindingView, Comparison, VersionedEstimate, forecast, recheck

DEST = HERE/'observations283b.zb64'
OUTCOMES = HERE/'applications283b.zb64'


def pins():
    check(a.c.digest(HERE/'PLAN283B.md')=='3e9eb831994894b76a384019ee844143e39ac4a435786cff31243672477c76e7')
    check(a.c.digest(Path(c.__file__))=='ca3b6c0c95d7b0589466c92e599f45da40b9dcd71a40bfc30bc8d0820f3c4ef4')
    paths = (HERE/'PLAN283B.md',Path(__file__),a.LAB/'phase_continuation_use.py')
    return c.pins() | {p.name:a.c.digest(p) for p in paths}


class Worker(c.Continuation):
    def compare(self,db,expected):
        (value,) = db.execute('SELECT val FROM slot WHERE id=? AND rev=?',
                              (self.slot,self.scope.version)).fetchone()
        self.mismatch = value!=expected
        self.compared = now()
        self.comparison = Comparison(self.scope,self.slot,self.compared,self.mismatch)

    async def consume(self,db,first_slot,expected):
        self.compare(db,expected)
        value = await self.result
        started = now()
        check(db.in_transaction)
        key = self.slot
        token = self.call.token
        gen = self.scope.generation
        changed = db.execute("""UPDATE slot SET val=?,rev=rev+1
                 WHERE id=? AND rev=? AND EXISTS
                  (SELECT 1 FROM reservation WHERE id=slot.id AND gen=?)""",
                 (value,key,self.scope.version,gen))
        check(changed.rowcount==1)
        db.execute('INSERT INTO attribution VALUES(?,?,?)',(key,token,gen))
        if key==first_slot:
            db.execute('INSERT INTO balances VALUES (?,?)',(token,value))
        else:
            db.execute('INSERT INTO lists VALUES (?,?)',(token,value))
        return started,now()


def view(db,issuer,w,task):
    return BindingView(sample(db,issuer,w,task),w.comparison)


def schedule():
    rng = Random(2832)
    for block in range(32):
        pairs = list(product(SIZES,range(1,5)))
        rng.shuffle(pairs)
        for n,g in pairs:
            yield block,n,g


async def pair(db,issuer,pipe,setup,n,g,rng):
    def names(size):
        return [format(x,'x') for x in rng.sample(range(1,1<<30),size)]
    slots = names(2)
    shift = rng.randrange(2)
    session,recipient,resource = names(3)
    target = n*(n+1)//2
    c.setup_store(db,slots,False)
    issuer.execute('CREATE TABLE orders(task TEXT PRIMARY KEY, operation TEXT,ref TEXT,gen INTEGER,issued INTEGER)')
    workers = []
    for _ in range(2):
        task,attempt,future,token,before = names(5)
        scope = Scope(session,task,attempt,resource,1,recipient,future,1)
        workers.append(Worker(scope,Call(token,before,'GET',0,CATALOG)))

    def replace():
        issue(db,issuer,workers,slots,names(2),2,shift)
        for w in workers:
            w.compare(db,target)

    issue(db,issuer,workers,slots,names(2),1,shift)
    tasks = [asyncio.create_task(w.consume(db,slots[0],target)) for w in workers]
    await asyncio.sleep(0)
    previous = [view(db,issuer,w,t) for w,t in zip(workers,tasks,strict=True)]
    if g==4:
        # External maintenance completed the old row before reassignment.
        with db:
            db.execute('UPDATE slot SET val=? WHERE id=?',(target,slots[0]))
    if g in (2,4):
        replace()
    model = VersionedEstimate(*setup)
    rows,values = [],[]
    for k,(w,t) in enumerate(zip(workers,tasks,strict=True)):
        pipe.send(n)
        first,x = receive(pipe)
        check(x==target)
        q = w.call
        opening = opened(model,q,k)
        receipt = (Seen(opening[1],q.before,opening[2]),)
        preparing = now()
        evidence = view(db,issuer,w,t)
        scope = current(db,w)
        start = now()
        pipe.send(q.token)
        at = now()
        preview = forecast(scope,q,at,(evidence,))
        got = now()
        full = model.observe_version(at,q,receipt,scope=scope,views=(evidence,),require_revision=True)
        delivered = now()
        check(preview==full.use)
        token,begin,end,value = receive(pipe)
        last,x = receive(pipe)
        check(token==q.token and value==x==target)
        closed = now()
        model.close(Result(q.token,q.before,200,False),closed=closed)
        check(not model.broken)
        values.append(value)
        rows.append(dict(opening=opening,read=q,scope=scope,previous=previous[k],event=evidence,
                         prepare=preparing,start=start,at=at,preview=preview,got=got,forecast=full,
                         delivered=delivered,begin=begin,end=end,controls=(first,last),closed=closed))
    if g==3:
        replace()
    # Both suspensions are sampled under the same reservation at the owner.
    # No other writer or issuer can reassign a slot before commit.
    with db,issuer:
        db.execute('BEGIN IMMEDIATE')
        issuer.execute('BEGIN IMMEDIATE')
        locked = now()
        for w,t,o in zip(workers,tasks,rows,strict=True):
            fresh = view(db,issuer,w,t)
            scope = current(db,w)
            at = now()
            answer = recheck(scope,w.call,at,(fresh,),o['event'],o['preview'],o['got'])
            o['refresh'] = (scope,fresh,at,answer,now())
        release = now()
        for w,value in zip(workers,values,strict=True):
            w.result.set_result(value)
        resumed = await asyncio.gather(*tasks)
    committed = now()
    return rows,(locked,release,resumed,committed,adjudication(db))


async def run(pipe):
    setup = f.model()
    observations,truth = [],[]
    rng = Random(28321)
    for block,n,g in schedule():
        with closing(sqlite3.connect(':memory:')) as db,closing(sqlite3.connect(':memory:')) as issuer:
            rows,applied = await pair(db,issuer,pipe,setup,n,g,rng)
        observations.append(rows)
        truth.append((block,n,g,applied))
    return observations,truth


def measure():
    check(not DEST.exists() and not OUTCOMES.exists())
    stamp = pins()
    ctx = c.get_context('spawn')
    parent,child = ctx.Pipe()
    worker = ctx.Process(target=c.reader,args=(child,),daemon=True)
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
    digest = c.store(DEST,dict(pins=stamp,observations=rows,
                            sqlite=sqlite3.sqlite_version,python=list(sys.version_info[:3])))
    print(digest,c.store(OUTCOMES,dict(observations=digest,ledger=applied)))


if __name__ == '__main__':
    check(sys.argv[1:]==['--measure'])
    measure()
