"""Two benign jobs, one SQL read, a separate receipt process, no network."""
import asyncio
from contextlib import closing
from itertools import product
from pathlib import Path
from random import Random
import sqlite3
import sys

import capture285 as c
from capture285 import (HERE, SIZES, get_context, now, check, book, SQL, receive,
                        Seen, Result, initiator, store)
from phase_material_coverage import (Attribution, MaterialEstimate, Observation,
                                     Parts, current, material_task)

OBS = HERE / 'observations286.zb64'
APP = HERE / 'applications286.zb64'


def pins():
    paths = (HERE / 'PLAN286.md', Path(__file__), c.a.LAB / 'phase_material_coverage.py')
    return c.pins() | {p.name:c.a.c.digest(p) for p in paths}


def schedule():
    rng = Random(286)
    for block in range(32):
        pairs = list(product(SIZES, range(1,7)))
        rng.shuffle(pairs)
        for size, mode in pairs:
            sides = [0,1]
            rng.shuffle(sides)
            for side in sides:
                yield block, size, mode, side


# The supervisor owns wanted. Computations are committed separately by the
# consumer. Neither table is read from the minimum-version cache.
SCHEMA = """
CREATE TABLE wanted(task, part, amount, PRIMARY KEY(task,part));
CREATE TABLE done(task, part, amount, PRIMARY KEY(task,part));
CREATE TABLE enabled(task PRIMARY KEY);
"""
DISPATCH = """SELECT EXISTS (
    SELECT w.task, w.part, w.amount FROM wanted w JOIN enabled e USING(task)
    EXCEPT SELECT task, part, amount FROM done)
    OR (SELECT planned FROM clock)"""


def fragments(db, rng, clients, needs):
    db.executescript(SCHEMA)
    for i, worker in enumerate(clients):
        task = worker.scope.task
        db.execute('INSERT INTO enabled VALUES (?)',(task,))
        amounts = rng.sample(range(3,60), 4)
        # Requirement calculated directly from the source document.
        for j,k in enumerate(amounts[:3]):
            db.execute('INSERT INTO wanted VALUES (?,?,?)',
                       (task, str(j), k*(k+1)//2))
        replaced = rng.randrange(3)
        # Three completed jobs per task. The third distinct fragment may
        # replace any one of the required parts, preserving row counts.
        for j in range(3):
            part = 3 if needs[i] and j == replaced else j
            result = sum(range(1, amounts[part]+1))
            db.execute('INSERT INTO done VALUES (?,?,?)',(task,str(part),result))
    db.commit()


def switch(db, workers):
    # Reassign outstanding work to the other job, leaving both consumers,
    # their three completed fragments, and operation identity in place.
    with db:
        for worker in workers:
            task = worker.scope.task
            done = dict(db.execute('SELECT part,amount FROM done WHERE task=?',(task,)))
            missing = set('012') - done.keys()
            if missing:
                db.execute('DELETE FROM wanted WHERE task=? AND part=?',(task,missing.pop()))
                db.execute('INSERT INTO wanted VALUES (?,?,?)',(task,'3',done['3']))
            else:
                db.execute('UPDATE wanted SET amount=amount+1 WHERE task=? AND part=?',(task,'0'))
        c.revise_order(db,workers)


def inventory(db, workers, q, table, source):
    out = []
    for worker in workers:
        start = now()
        rows = tuple(db.execute('SELECT part,amount FROM '+table+' WHERE task=? ORDER BY part',
                                (worker.scope.task,)))
        out.append(Parts(worker.scope, q, worker.slot, source, rows, True, start, now()))
    return tuple(out)


def observe(db, workers, waiters, q, activation, model, prior):
    start = now()
    scopes, view = c.snapshot(db, q, workers, waiters, activation)
    orders = inventory(db, workers, q, 'wanted', 'order')
    journal = inventory(db, workers, q, 'done', 'consumer')
    record = Observation(scopes, q, view, orders, journal)
    at = now()
    packet = model.prepare(at, q, prior, record=record)
    issued = now()
    check(packet is not None)
    return dict(observation=record, start=start, at=at, packet=packet, issued=issued)


def adverse(record, at):
    x,y = record.journal
    a,b = record.orders
    # Change complete observations, without breaking the scope or timestamps.
    wrong = []
    for log, order in zip((x,y),(a,b),strict=True):
        pieces = order.pieces
        if set(pieces) <= set(log.pieces):
            part, val = pieces[0]
            pieces = ((part,val+1), *pieces[1:])
        wrong.append(log._replace(pieces=pieces))
    def choice(logs):
        return material_task(record._replace(journal=logs), at)
    return dict(shared=choice(tuple(wrong)), lost=choice((x,)),
                late=choice((x._replace(received=at),y)), duplicate=choice((x,x)),
                incomplete=choice((x,y._replace(complete=False))),
                neighbor=choice((x._replace(scope=y.scope),y)),
                generation=choice((x,y._replace(scope=b.scope._replace(
                    generation=b.scope.generation+1)))),
                forged_source=choice((x._replace(source='order'),y)))


def material(db, q, workers, names):
    # Stored after the forecast, without passing the final ledger to the model.
    return dict(tasks=names, token=q.token, session=workers[0].scope.session,
                wanted=list(db.execute('SELECT * FROM wanted ORDER BY task,part')),
                done=list(db.execute('SELECT * FROM done ORDER BY task,part')),
                planned=db.execute('SELECT planned FROM clock').fetchone()[0])


def verify_dispatch(items):
    output = []
    with closing(book(SIZES[0])) as small, closing(book(SIZES[1])) as large:
        tables = dict(zip(SIZES, (small,large)))
        for db in tables.values():
            db.executescript(SCHEMA+'CREATE TABLE clock(planned);')
        for job in items:
            db = tables[job['n']]
            db.executescript('DELETE FROM wanted; DELETE FROM done; DELETE FROM clock;')
            db.executemany('INSERT INTO wanted VALUES (?,?,?)',job['wanted'])
            db.executemany('INSERT INTO done VALUES (?,?,?)',job['done'])
            db.execute('INSERT INTO clock VALUES (?)',(job['planned'],))
            trace = []
            for group in ((),job['tasks'][:1],job['tasks'][1:],job['tasks']):
                db.execute('DELETE FROM enabled')
                db.executemany('INSERT INTO enabled VALUES (?)',[(t,) for t in group])
                seen = []
                db.set_trace_callback(seen.append)
                try:
                    if db.execute(DISPATCH).fetchone()[0]:
                        check(db.execute(SQL).fetchone()[0]==job['total'])
                finally:
                    db.set_trace_callback(None)
                trace.append(seen.count(SQL))
            output.append(dict(job, trace=trace))
    return output

async def trial(reader, consumer, setup, rng, db, block, n, mode, side):
    q,workers = c.create(rng, 1, side, db)
    for i,worker in enumerate(workers):
        higher = (i!=side) if mode==2 else (i==side and mode!=3)
        db.execute('UPDATE demand SET minimum=(SELECT version FROM cache '
                   'WHERE slot=demand.slot)+? WHERE task=?',(int(higher),worker.scope.task))
    db.execute('UPDATE clock SET planned=?',(int(mode==5),))
    fragments(db,rng,workers,[i==side or mode==4 for i in range(2)])
    tasks = [asyncio.create_task(w.work(db)) for w in workers]
    await asyncio.sleep(0)
    reader.send(n)
    before = receive(reader)
    names = [w.scope.task for w in workers]
    model = MaterialEstimate(*setup)
    opening = c.opened(model,q,0)
    prior = (Seen(opening[1],q.before,opening[2]),)
    # The recipient is waiting by identity, not told the expected side.
    consumer.send((q.token,1+int(mode==6),tuple(names)))
    check(receive(consumer))
    activation = now()
    old = None
    if mode==6:
        old_model = MaterialEstimate(*setup)
        t0,token,t1 = opening
        old_model.estimate(t0,c.Call(token,'line0','POST',q.service,c.prior.OPEN))
        old_model.close(Result(token,q.before,200,False),True,access_source=True,closed=t1)
        old = observe(db,workers,tasks,q,activation,old_model,prior)
        switch(db,workers)
        change = now()
        old_check = current(old['packet'],q,tuple(w.scope for w in workers),change)
        old.update(change=change, checked=old_check)
        activated = change
    else:
        activated = activation
    data = observe(db,workers,tasks,q,activated,model,prior)
    prepared = data['packet']
    verified_at = now()
    # Read the live generation from the owner, not the cached packet.
    generations = dict(db.execute('SELECT task,gen FROM orders'))
    scopes = tuple(w.scope._replace(generation=generations[w.scope.task]) for w in workers)
    used = now()
    answer = current(prepared,q,scopes,used)
    # SQL starts independently. Its completion never waits for the recipient.
    check(db.execute(DISPATCH).fetchone()[0])
    sent = now()
    reader.send(q.token)
    issued = now()
    consumer.send((q.token,scopes[0].generation,*answer))
    delivered,received = receive(consumer)
    token,begin,end,value,after = receive(reader)
    check(delivered==(q.token,scopes[0].generation,*answer) and token==q.token)
    check(value==n*(n+1)//2)
    closed = now()
    model.close(Result(q.token,q.before,200,False),closed=closed)
    check(not model.broken)
    with db:
        applied = now()
        workers[0].result.set_result(value)
        await asyncio.gather(*tasks)
    committed = now()
    obs = data['observation']
    data.update(activation=activation, opening=opening, previous=old,
                controls=(before,after), verified_at=verified_at, live=scopes, used=used,
                answer=answer,sent=sent,issued_to_pipe=issued,received=received,
                delivered=delivered, begin=begin,end=end,closed=closed,
                legacy=initiator(obs.scopes,q,data['at'],(obs.batch,)),
                faults=adverse(obs,data['at']))
    job = dict(material(db,q,workers,names),block=block,n=n,mode=mode,total=value,
               updates=list(db.execute('SELECT task,prior,actual FROM updates')),
               applied=applied, committed=committed)
    return data,job


async def run(reader, consumer):
    rng = Random(28601)
    setup = c.f.model()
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
    connections,workers = [],[]
    try:
        for target in (c.read_service,c.receiver):
            sender,peer = ctx.Pipe()
            worker = ctx.Process(target=target,args=(peer,),daemon=True)
            worker.start()
            peer.close()
            connections.append(sender)
            workers.append(worker)
            check(receive(sender))
        rows,jobs = asyncio.run(run(*connections))
        check(pins()==stamp and len(rows)==len(jobs)==768)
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
    print(digest,store(APP,dict(observations=digest,ledger=verify_dispatch(jobs))))


if __name__ == '__main__':
    check(sys.argv[1:]==['--measure'])
    measure()
