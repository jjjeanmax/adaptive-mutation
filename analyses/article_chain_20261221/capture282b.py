"""Neutral future and cache trial. The measurement is not a network deadline."""
import asyncio
from contextlib import closing
from itertools import product
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now
from capture282 import HERE, a, check, SQL, verify_or_write
from phase_consumer_dependency import Link, Snapshot, dependency

DATA = HERE/'dependencies282b.json'
LEDGER = HERE/'continuations282b.json'
PLAN = '57f1c1e48c2d8ef4048dd3e21982afaf8d225ba3ca82f9ae7e8cc49441d89962'
LINK = Link('consumer','task','resource',1,'reply')


def pins():
    plan = HERE/'PLAN282B.md'
    check(a.c.digest(plan)==PLAN)
    paths = (plan, Path(__file__), HERE/'capture282.py', a.LAB/'phase_consumer_dependency.py')
    return {p.name:a.c.digest(p) for p in paths}


def schedule():
    rng = Random(2821)
    for block in range(16):
        pairs = list(product((4096,65536),('I','II','III')))
        rng.shuffle(pairs)
        for n,group in pairs:
            states = [('update','fresh'),{'I':('list','early'),'II':('list','fresh'),
                                          'III':('update','late')}[group]]
            rng.shuffle(states)
            for use,route in states:
                yield block,n,group,use,route


async def consume(expected,stored,reply,journal):
    changed = stored!=expected
    journal.append((now(),changed))
    if changed:
        source,number = await reply
    else:
        source,number = 'stored',stored
    journal.append((now(),source,number))
    return number


async def begin(expected,stored):
    journal = []
    reply = asyncio.get_running_loop().create_future()
    task = asyncio.create_task(consume(expected,stored,reply,journal))
    await asyncio.sleep(0)
    check(journal)
    return task,reply,journal


def snapshot(task,reply,journal):
    # CPython only. Object identity verifies the wait, not a pending flag on
    # a consumer that could actually be waiting for another result.
    stopped = not task.done()
    if stopped:
        check(task._fut_waiter is reply and not reply.done())
    sampled = now()
    return Snapshot(LINK,*journal[0],sampled,stopped,now(),True)


def answer(s):
    at = now()
    return s,at,dependency(LINK,at,(s,)),now()


async def trial(book,n,use,route):
    target = n*(n+1)//2
    with closing(sqlite3.connect(':memory:')) as db:
        db.executescript('CREATE TABLE balance(value); INSERT INTO balance VALUES(0);'
                         'CREATE TABLE inventory(value);')
        stored = db.execute('SELECT value FROM balance').fetchone()[0]
        task,reply,journal = await begin(target,stored)
        if route=='early':
            reply.set_result(('cached',target))
            await task
        initial = answer(snapshot(task,reply,journal))
        begin_read = now()
        value = book.execute(SQL).fetchone()[0]
        end_read = now()
        if route=='late':
            reply.set_result(('cached',target))
            await task
        current = answer(snapshot(task,reply,journal))
        if not reply.done():
            reply.set_result(('fresh',value))
        resumed = await task
        check(value==resumed==target and len(journal)==2)
        if use=='update':
            db.execute('UPDATE balance SET value=?',(value,))
        else:
            db.execute('INSERT INTO inventory VALUES(?)',(value,))
        db.commit()
        state = (db.execute('SELECT value FROM balance').fetchone()[0],
                 db.execute('SELECT sum(value) FROM inventory').fetchone()[0])
        finished = now()
        # Copy only the consumer's prefix, correct the stored value. The
        # producer is never consulted to decide the original dependency.
        with closing(sqlite3.connect(':memory:')) as copy:
            copy.execute('CREATE TABLE balance(value)')
            copy.execute('INSERT INTO balance VALUES(?)',(target,))
            alt,other,log = await begin(target,copy.execute('SELECT value FROM balance').fetchone()[0])
            control = snapshot(alt,other,log)
            check(alt.done() and await alt==target and not other.done())
            other.cancel()
        return (initial,begin_read,end_read,current),(journal[1],state,finished,control,log[1])


async def run():
    forecasts,outcomes = [],[]
    schedule_rows = list(schedule())
    for block,n,group,use,route in schedule_rows:
        with closing(sqlite3.connect(':memory:')) as db:
            db.execute('CREATE TABLE book(x INTEGER NOT NULL)')
            db.executemany('INSERT INTO book VALUES (?)',((i,) for i in range(1,n+1)))
            db.commit()
            event,ledger = await trial(db,n,use,route)
        forecasts.append(event)
        outcomes.append((block,n,group,ledger))
    return forecasts,outcomes


if __name__ == '__main__':
    check(sys.argv[1:]==['--measure'] and not DATA.exists() and not LEDGER.exists())
    stamp = pins()
    forecasts,outcomes = asyncio.run(run())
    check(pins()==stamp and len(forecasts)==192)
    digest = verify_or_write(DATA,dict(pins=stamp,rows=forecasts),True)
    print(digest,verify_or_write(LEDGER,dict(forecasts=digest,ledger=outcomes),True))
