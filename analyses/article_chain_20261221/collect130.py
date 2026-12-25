"""Two local SQLite workers and a passive observer, no waiting for decisions."""
import gzip
from pathlib import Path
import sqlite3
import sys
import time

from collect128 import (Invocation, clock, design, digest, get_context, pack, pull,
                        require, SystemRandom, token_hex)
from phase_first_row import Assignment, Effect, FirstRow, Estimates


def enrollment(db, key, version, recipient):
    with db:
        db.execute('INSERT INTO work VALUES(?,?,?,?,?,?)', (*key, version, recipient))
    row = db.execute('SELECT * FROM work WHERE op=?', (key.call,)).fetchone()
    return Assignment(Invocation(*row[:4]), row[4], row[5], clock())


def table(name):
    db = sqlite3.connect(':memory:')
    db.execute('CREATE TABLE work(sid,task,serial,op PRIMARY KEY,v,dest)')
    if name:
        db.executescript('CREATE TABLE source(k PRIMARY KEY,body);'
                         'CREATE TABLE sink(k PRIMARY KEY,v,dest);')
        db.executemany('INSERT INTO source VALUES(?,?)',
            (('K%04d'%i, bytes((17*i+31*j+7)%251 for j in range(16))) for i in range(256)))
        db.commit()
    return db


def publish(channel, active, receiver, mask, value, start):
    block, ready = channel
    kind = {str:3, bytes:4, int:1}[type(value)]
    if kind == 1 and value in (0, 1):
        kind = 2
    k = active.key
    block[:] = (int(k.session, 16), ord(k.task), k.serial, int(k.call, 16),
                int(active.version, 16), active.recipient, active.available,
                receiver, mask, kind, start, clock())
    ready.release()


class Access:
    def __init__(self, row):
        self.row = row
        self.mask = 0

    def __getitem__(self, index):
        self.mask |= 1 << index
        return self.row[index]


def convert(row, eager, function):
    return function((row[0], row[1]) if eager else row)


FUNCTIONS = (lambda r:len(r[0]), lambda r:int(r[1] is not None),
             lambda r:int(r[0]=='K0000'), lambda r:'from_a_to_b', lambda r:r[1])


def once(db, n, cache, handler, target, gate, channel, active):
    db.execute('DELETE FROM sink')
    db.commit()
    f = FUNCTIONS[handler-1]
    gate.wait(timeout=20)
    start = clock()
    rows = db.execute('SELECT k,body FROM source ORDER BY rowid LIMIT ?', (n,)).fetchall()
    if channel is not None:
        probe = Access(rows[0])
        value = convert(probe, cache, f)
        publish(channel, active, target, probe.mask, value, start)
    else:
        value = convert(rows[0], cache, f)
    batch = [(rows[0][0], value, target)]
    batch.extend((r[0], convert(r,cache,f), target) for r in rows[1:])
    db.executemany('INSERT INTO sink VALUES(?,?,?)', batch)
    db.commit()
    end = clock()
    output = [[k,v.hex() if type(v) is bytes else v,t]
              for k,v,t in db.execute('SELECT k,v,dest FROM sink ORDER BY k')]
    return start, end, digest(output)


def worker(control, channels, gate):
    db = table(True)
    try:
        while (item:=control.recv()) is not None:
            n, cache, first, jobs = item
            archive = []
            for slot, (key, version, owner, h, dest) in zip(channels, jobs, strict=True):
                active = enrollment(db, key, version, owner)
                runs = {}
                for measured in (first, 1-first):
                    runs[measured] = once(db, n, cache, h, dest, gate,
                                          slot if measured else None, active)
                a, b, d = runs[1]
                x, y, e = runs[0]
                archive.append(dict(key=key, start=a, end=b, digest=d, control_start=x,
                                    control_end=y, control_digest=e))
            control.send(archive)
    finally:
        db.close()


def accept(channel, plan, prepared, observer):
    sid, task, seq, cid, ver, owner, at, target, mask, kind, start, seen = channel[:]
    key = Invocation(f'{sid:016x}', chr(task), seq, f'{cid:016x}')
    actual = Assignment(key, f'{ver:016x}', owner, at)
    event = Effect(target, mask, kind, start, seen)
    received = clock()
    reading = observer.observe(actual, event, received, complete=True)
    issued = clock()
    # Local consumer gets both estimates in one immutable record.
    local = observer.delivered(reading, start, received, clock())
    delivered = clock()
    if delivered-start >= 250_000_000:
        local = Estimates()
    require(key == plan.key, 'unexpected sensor slot')
    return dict(key=key, version=plan.version, registered=plan.recipient,
                exec_version=actual.version, exec_owner=owner, exec_at=at,
                receiver=target, mask=mask, kind=kind, full=local.full, shape=local.shape,
                t=[plan.available, prepared, start, seen, received, issued, delivered])


def observe(control, channels):
    while (batch:=control.recv()) is not None:
        observers = [FirstRow(x, exercise=True) for x in batch]
        prepared = clock()
        control.send(True)
        answers = [None]*4
        stop = time.monotonic()+25
        # Rotate the first inspected worker. Never use a peer decision.
        index = 0 if int(batch[0].key.call,16)%2 else 2
        order = (index, 2-index, index+1, 3-index)
        todo = 4
        while todo:
            for i in order:
                if answers[i] is None and channels[i][1].acquire(False):
                    answers[i] = accept(channels[i][0], batch[i], prepared, observers[i])
                    todo -= 1
            if time.monotonic() > stop:
                raise TimeoutError('missing observation')
        control.send(answers)


def collect(folder):
    rng = SystemRandom()
    cases = design(rng)
    db = table(False)
    ctx = get_context('spawn')
    gate = ctx.Barrier(2)
    channels = [(ctx.RawArray('Q',12), ctx.Semaphore(0)) for _ in range(4)]
    a,b,c = links = [ctx.Pipe() for _ in range(3)]
    workers = [ctx.Process(target=worker, args=(port[1], pair, gate))
               for port,pair in ((a,channels[:2]),(b,channels[2:]))]
    workers.append(ctx.Process(target=observe, args=(c[1],channels)))
    folder.mkdir(exist_ok=False)
    try:
        for proc in workers:
            proc.start()
        with gzip.open(folder/'seen.jsonl.gz','xb',compresslevel=3) as out, \
                gzip.open(folder/'truth.jsonl.gz','xb',compresslevel=3) as refs:
            for n,cache,rep,bits,handlers in cases:
                sid = token_hex(8)
                first = rng.randrange(2)
                jobs, plans, records = [], [], []
                for i,(bit,h) in enumerate(zip(bits,handlers,strict=True)):
                    k = Invocation(sid,'ab'[i//2],1+i%2,token_hex(8))
                    version = token_hex(8)
                    owner = rng.randrange(3)
                    recipient = (owner+rng.choice((1,2)))%3 if bit else owner
                    jobs.append((k,version,owner,h,recipient))
                    plans.append(enrollment(db,k,version,owner))
                    records.append(dict(version=version, owner=owner, handler=h, n=n,
                                        receiver=recipient, cache=cache, rep=rep, first=first))
                c[0].send(plans)
                require(pull(c[0]) is True, 'registration')
                a[0].send((n, cache, first, jobs[:2]))
                b[0].send((n, cache, first, jobs[2:]))
                out.write(pack(pull(c[0]))+b'\n')
                measured = pull(a[0])+pull(b[0])
                refs.write(pack([fact|job for fact,job in zip(measured,records,strict=True)])+b'\n')
        for link in links:
            link[0].send(None)
        for proc in workers:
            proc.join(20)
            require(proc.exitcode == 0, 'worker exit')
    finally:
        db.close()
        for proc in workers:
            if proc.is_alive():
                proc.terminate()
                proc.join(5)


if __name__ == '__main__':
    collect(Path(sys.argv[1]))
