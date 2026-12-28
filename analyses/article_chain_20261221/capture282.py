"""New, neutral, paired SQLite jobs with an evaluator outside the worker thread."""
from contextlib import closing
from itertools import product
from pathlib import Path
from queue import Full, Queue, SimpleQueue
from random import Random
import sqlite3
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from time import perf_counter_ns as now
from nosource282 import a, check, f, HERE, MODEL, verify_or_write
from phase_request_arrival import Call, Result
from phase_request_handler_history import CATALOG, OPEN
from phase_request_dispatch_evidence import DispatchEvidence, QueueEvent

DEST = HERE/'dispatch282.json'
USES = HERE/'uses282.json'
SQL = 'SELECT sum(x) FROM book'
PLAN = '8ff5cee9656dbd53e2bda88020987955866c83d3c48202bde6a547815774e16e'


def pins():
    check(a.c.digest(HERE/'PLAN282.md') == PLAN)
    _,rules = f.model()
    paths = (HERE/'PLAN282.md',HERE/'model222.json',HERE/'format262.json',Path(__file__),MODEL)
    return {p.name:a.c.digest(p) for p in paths} | {
        'rules':a.pin(repr(sorted(rules.items())).encode()),
        'implementation':a.pin(b''.join(
            p.name.encode()+a.c.digest(p).encode()
            for p in sorted(a.LAB.glob('phase_request_*.py'))))}


def schedule():
    rng = Random(282)
    for block in range(16):
        pairs = list(product((4096,65536),('busy','capacity'),(1,3)))
        rng.shuffle(pairs)
        for n,cause,count in pairs:
            jobs = [0,1]
            rng.shuffle(jobs)
            yield block,n,cause,count,jobs


def initialise(path,n):
    with closing(sqlite3.connect(path)) as db:
        db.execute('CREATE TABLE book(x INTEGER NOT NULL)')
        db.executemany('INSERT INTO book VALUES (?)',((i,) for i in range(1,n+1)))
        db.commit()


def attempt(db,other,q,cause):
    """The queue event precedes the service's common error projection."""
    backlog = Queue(maxsize=1)
    if cause == 'busy':
        other.execute('BEGIN IMMEDIATE')
        try:
            db.execute('BEGIN IMMEDIATE')
        except sqlite3.OperationalError as err:
            check(err.sqlite_errorcode == sqlite3.SQLITE_BUSY)
        else:
            raise RuntimeError('missing contention')
    else:
        backlog.put_nowait(None)
    try:
        backlog.put_nowait(q)
    except Full:
        event = 'full'
    else:
        event = 'queued'
    stamp = now()
    if event == 'queued':
        other.rollback()
        check(backlog.get_nowait() is q)
    else:
        check(backlog.get_nowait() is None)
    return event,stamp,now()


def prefix(adapter,db,other,cause,count):
    rows = []
    for i in range(count+1):
        q = Call(f'open{i}','pending','POST',0,OPEN)
        at = now()
        mask = adapter.estimate(at,q)
        if i<count:
            tag,stamp,received = attempt(db,other,q,cause)
            events = (QueueEvent(q,tag,'',stamp,received),)
            r,bit = Result(q.token,q.before,401,False),False
        else:
            db.execute('BEGIN IMMEDIATE')
            db.commit()
            events = ()
            r,bit = Result(q.token,'current',200,False),True
        closed = now()
        adapter.close(r,bit,access_source=True,admissions=events,closed=closed)
        check(not adapter.broken)
        rows.append((at,q,mask,events,r,bit,closed))
    return q,rows


def control(db,expected):
    start = now()
    value = db.execute(SQL).fetchone()[0]
    elapsed = now()-start
    check(value == expected)
    return elapsed


def execute(path,expected,inbox,events,done):
    with closing(sqlite3.connect(path)) as db:
        first = control(db,expected)
        while True:
            job = inbox.get()
            claimed = now()
            if job is None:
                return
            q,opening = job
            try:
                events.put((q,opening,claimed))
                start = now()
                value = db.execute(SQL).fetchone()[0]
                end = now()
                last = control(db,expected)
                done.put((value,start,end,first,last))
            except Exception as exc:
                done.put(exc)
                return


def sample(path,db,other,setup,cause,count,expected):
    inbox,events,done = SimpleQueue(),SimpleQueue(),SimpleQueue()
    worker = Thread(target=execute,args=(path,expected,inbox,events,done),daemon=True)
    adapter = DispatchEvidence(*setup)
    opened,rows = prefix(adapter,db,other,cause,count)
    worker.start()
    try:
        read = Call('read','current','GET',0,CATALOG)
        posted = now()
        inbox.put((read,opened.token))
        observed,opening,claimed = events.get(timeout=5)
        received = now()
        evidence = QueueEvent(observed,'claimed',opening,claimed,received)
        at = now()
        prediction = adapter.estimate(at,read,claims=(evidence,))
        delivered = now()  # local caller has the complete immutable answer
        used = [s.used for s in adapter._states]
        check(not adapter.broken and observed is read)
        measure = done.get(timeout=5)
        if isinstance(measure,Exception):
            raise measure
        value,start,end,first,last = measure
        check(value == expected)
        adapter.close(Result('read','current',200,False),closed=now())
        check(not adapter.broken)
        return dict(prefix=rows,posted=posted,claim=evidence,at=at,forecast=prediction,
                    delivered=delivered,used=used,begin=start,end=end,controls=[first,last]),value
    finally:
        inbox.put(None)
        worker.join(timeout=5)
        check(not worker.is_alive())


def snapshot(db):
    return [db.execute('SELECT value FROM balance').fetchone()[0],
            db.execute('SELECT sum(value) FROM inventory').fetchone()[0]]


def pair(path,n,cause,count,jobs,setup):
    expected = n*(n+1)//2
    with closing(sqlite3.connect(path,timeout=0)) as db, \
         closing(sqlite3.connect(path,timeout=0)) as other:
        for use in jobs:
            with closing(sqlite3.connect(':memory:')) as sink:
                sink.executescript('CREATE TABLE balance(value); INSERT INTO balance VALUES (0);'
                                   'CREATE TABLE inventory(value);')
                before = snapshot(sink)
                check(before[0] != expected)
                data,value = sample(path,db,other,setup,cause,count,expected)
                if use == 0:
                    sink.execute('UPDATE balance SET value=?',(value,))
                else:
                    sink.execute('INSERT INTO inventory VALUES (?)',(value,))
                sink.commit()
                yield data,(before,snapshot(sink),now())


def capture(dest,uses):
    check(not dest.exists() and not uses.exists())
    stamp,setup = pins(),f.model()
    observations,ledger = [],[]
    with TemporaryDirectory() as folder:
        paths = {n:Path(folder)/f'{n}.db' for n in (4096,65536)}
        for n,path in paths.items():
            initialise(path,n)
        for block,n,cause,count,jobs in schedule():
            for data,outcome in pair(paths[n],n,cause,count,jobs,setup):
                observations.append(data)
                ledger.append((block,n,cause,count,outcome))
    check(len(observations)==256 and pins()==stamp)
    digest = verify_or_write(dest,dict(pins=stamp,rows=observations,
                                        sqlite=sqlite3.sqlite_version),True)
    print(digest,verify_or_write(uses,dict(observations=digest,ledger=ledger),True))


if __name__ == '__main__':
    check(sys.argv[1:]==['--measure'])
    capture(DEST,USES)
