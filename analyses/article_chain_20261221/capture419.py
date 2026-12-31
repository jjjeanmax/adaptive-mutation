"""Only closed, synthetic, in-memory work. No external I/O in the measured service."""
from itertools import product, permutations
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sqlite3
import sys
import threading
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture418 import (fixtures, z, inspect_plan, fetch, probe, status,
                        require, commit, digest, verify_or_write)
from phase_admission419 import Receiver, Ticket, project, ROUTINE, CASE, EMPTY

ARMS = ('control', 'late', 'early', 'direct', 'lost', 'slot')
EXECUTORS = (object(), object())


def scenario(limit):
    rng = Random(4190)
    design = list(product(permutations(range(3)), range(8)))
    Random(418).shuffle(design)
    gen = 0
    for block, values, field, kind, cmd, _ in fixtures(limit):
        (a, b, c), repeat = design[block]
        require(field == 1 << (b if repeat & 4 else c))
        targets = ((1 << a) | (1 << b), (1 << a) | (1 << c))
        if (block + repeat) % 2:
            targets = targets[::-1]
        for rev in range(2):
            spec = field if rev == 0 else (field ^ (1 << b) ^ (1 << c))
            cases = list(product((0, 1), (ROUTINE, CASE), (False, True)))
            order = list(ARMS)
            rng.shuffle(cases)
            rng.shuffle(order)
            yield gen, block, rev, kind, values, spec, cmd, targets, cases, order
            gen += 1


def open_service():
    db = z.P()
    z.check(z.connect(b':memory:', z.C.byref(db)))
    z.check(z.sql(db, b'create table source(x,y,z);insert into source values(0,0,0)',
                  None, None, None))
    return db, z.Statement(db, b'SELECT x,y,z FROM source'), z.Statement(
        db, b'UPDATE source SET x=?1,y=?2,z=?3')


def serve(q, done, source):
    """Single receiver owns the execution and a private receipt database."""
    sink = sqlite3.connect(':memory:')
    sink.executescript('CREATE TABLE jobs (i INTEGER PRIMARY KEY, f INTEGER);'
                       'CREATE TABLE first(i,x); CREATE TABLE second(i,y,z)')
    r = Receiver()
    done.put(True)
    try:
        while True:
            batch = q.get()
            if batch is None:
                break
            arm, flags = batch
            # This job ledger is part of the application in every arm.
            sink.execute('DELETE FROM jobs')
            sink.executemany('INSERT INTO jobs VALUES (?,?)', enumerate(flags))
            sink.execute('DELETE FROM first')
            sink.execute('DELETE FROM second')
            done.put(True)
            stamps = []
            for i in range(len(flags)):
                item = q.get()
                if item is None:
                    return
                start = now()
                token, admitted, live, observed, targets, context, hidden = item
                stmt = live.statement
                revision = status(stmt.ptr, 5, 0)
                prior = prior_ns = final = final_ns = None
                if arm in ('early', 'direct', 'lost', 'slot'):
                    # The slot baseline incorrectly accepts the prior registration.
                    if arm == 'slot' and observed is not None:
                        check, v = observed.ticket, observed.expected_revision
                    else:
                        check, v = live, revision
                    prior = r.begin(token, check, v, observed, targets, context)
                    prior_ns = now()
                flag, = sink.execute('SELECT f FROM jobs WHERE i=?', (i,)).fetchone()
                z.check(z.number(stmt.ptr, 4, flag))
                bound = now()
                if arm == 'late':
                    final = r.begin(token, live, revision, observed, targets, context,
                                    branch=None if hidden else flag)
                    final_ns = now()
                elif arm != 'control':
                    if hidden:
                        final, final_ns = prior, prior_ns
                    else:
                        final = r.resolve(token, check, v, flag)
                        final_ns = now()
                read = now()
                values = fetch(source)
                for j, value in enumerate(values, 1):
                    z.check(z.number(stmt.ptr, j, value))
                use = now()
                out = fetch(stmt)
                require(status(stmt.ptr, 5, 0) == revision)
                sink.execute('INSERT INTO first VALUES (?,?)', (i, out[0]))
                sink.execute('INSERT INTO second VALUES (?,?,?)', (i, *out[1:]))
                end = now()
                stamps.append((admitted, start, prior_ns, prior, bound,
                               final_ns, final, read, use, end, values, flag))
                r.close()
            results = tuple(sink.execute(
                'SELECT x,y,z FROM first JOIN second USING(i) ORDER BY i'))
            done.put((stamps, results))
    except BaseException as exc:
        done.put(exc)
    finally:
        sink.close()


def receive(done):
    result = done.get(timeout=30)
    if isinstance(result, BaseException):
        raise result
    return result


def collect(limit=48):
    require(z.version() == b'3.49.1' and sqlite3.sqlite_version == '3.49.1')
    db, source, update = open_service()
    q, done = SimpleQueue(), SimpleQueue()
    worker = threading.Thread(target=serve, args=(q, done, source), daemon=True)
    records, actual = [], []
    previous = {}
    worker.start()
    try:
        require(receive(done) is True)
        for gen, block, rev, kind, values, field, sql, targets, cases, order in scenario(limit):
            for i, value in enumerate(values, 1):
                z.check(z.number(update.ptr, i, value))
            z.check(z.step(update.ptr), z.DONE)
            update.finish()
            packets, outputs = {}, {}
            command = sql.encode('ascii')
            for arm in order:
                q.put((arm, tuple(x[0] for x in cases)))
                require(receive(done) is True)
                t0 = now()
                statement = z.Statement(db, command)
                try:
                    require(statement.shape() == (True, 3))
                    live = Ticket(EXECUTORS[rev], statement, gen, field)
                    record = None
                    if arm != 'control':
                        model = probe(statement) if arm == 'direct' else inspect_plan(statement)
                        record = project(live, model, status(statement.ptr, 5, 0))
                    old = previous.get(arm)
                    previous[arm] = record
                    visible = old if arm in ('lost', 'slot') else record
                    registered = now()
                    completed = []
                    for _, context, hidden in cases:
                        token = object()
                        admitted = now()
                        q.put((token, admitted, live, visible, targets, context, hidden))
                        completed.append(now())
                    events, results = receive(done)
                    require(len(results) == len(cases) == len(events))
                    packets[arm] = t0, registered, events, completed
                    outputs[arm] = results
                finally:
                    statement.retire()
            records.append((gen, block, rev, kind, field, targets, cases, order, packets))
            actual.append((values, sql, outputs))
    finally:
        q.put(None)
        worker.join(timeout=30)
        require(not worker.is_alive())
        source.retire()
        update.retire()
        z.check(z.close(db))
    return records, actual


if __name__ == '__main__':
    require(not (HERE/'seal419.json').exists())
    rows, actual = collect()
    seal = commit(rows, dict(outcomes=digest(actual), arms=list(ARMS), tasks=len(rows)*8,
                             sqlite=z.version().decode(), python=sys.version.split()[0]), 'seal419.json')
    require(digest(actual) == seal['outcomes'])
    from score419 import evaluate
    summary = evaluate(rows, actual, seal)
    verify_or_write('results419.json', summary)
    print(summary['cases'])
