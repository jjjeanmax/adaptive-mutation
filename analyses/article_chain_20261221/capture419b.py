"""Long-lived prepared operators and fresh tickets in two threads, offline."""
from itertools import product
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sqlite3
import sys
import threading
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture419 import (z, require, commit, digest, verify_or_write, fetch, probe,
                        inspect_plan, status, open_service, receive, EXECUTORS,
                        Receiver, Ticket, project, ROUTINE, CASE, scenario as original)
from phase_reuse419b import Reuse, install

ARMS = ('control', 'model', 'fast', 'direct', 'table', 'lost')
TABLE = ('fast', 'table', 'lost')


def scenario(limit=48):
    rng = Random(41923)
    baseline = iter(original(limit))
    for j, first in enumerate(baseline):
        second = next(baseline)
        _, block, _, kind, values, field, sql, targets, _, _ = first
        require(second[6:8] == (sql, targets) and field != second[5])
        for rev in range(6):
            cases = list(product((0, 1), (ROUTINE, CASE), (False, True)))
            order = list(ARMS)
            rng.shuffle(cases)
            rng.shuffle(order)
            spec = second[5] if rev % 2 else field
            yield j*6+rev, block, rev, kind, values, spec, sql, targets, cases, order


def serve(q, done, source):
    sink = sqlite3.connect(':memory:')
    sink.executescript('CREATE TABLE jobs (i INTEGER PRIMARY KEY, f INTEGER);'
                       'CREATE TABLE first(i,x); CREATE TABLE second(i,y,z)')
    simple, cached = Receiver(), Reuse()
    done.put(True)
    try:
        while True:
            batch = q.get()
            if batch is None:
                break
            arm, flags = batch
            # Actual branch values are not in the queue or in the projection.
            sink.execute('DELETE FROM jobs')
            sink.executemany('INSERT INTO jobs VALUES (?,?)', enumerate(flags))
            sink.execute('DELETE FROM first')
            sink.execute('DELETE FROM second')
            r = cached if arm in TABLE else simple
            stamps = []
            done.put(True)
            for i in range(len(flags)):
                item = q.get()
                if item is None:
                    return
                start = now()
                token, admitted, live, observed, targets, context, hidden = item
                stmt = live.statement
                revision = status(stmt.ptr, 5, 0)
                prior = prior_ns = final = final_ns = None
                if arm != 'control':
                    prior = r.begin(token, live, revision, observed, targets, context)
                    prior_ns = now()
                flag, = sink.execute('SELECT f FROM jobs WHERE i=?', (i,)).fetchone()
                z.check(z.number(stmt.ptr, 4, flag))
                bound = now()
                if arm != 'control':
                    if hidden:
                        final, final_ns = prior, prior_ns
                    else:
                        final = r.resolve(token, live, revision, flag)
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


class Program:
    """One current prepared handle per arm and a deliberately stale control."""
    def __init__(self):
        self.stmt = self.model = self.table = self.old = self.revision = None

    def close(self):
        if self.stmt is not None:
            self.stmt.retire()
            self.stmt = None

    def register(self, db, command, arm, gen, rev, field, targets):
        if rev in (0, 4):
            self.close()
            self.old = self.table if rev else None
            self.stmt = z.Statement(db, command)
            require(self.stmt.shape() == (True, 3))
            if arm != 'control':
                build = probe if arm in ('direct', 'table') else inspect_plan
                self.model = build(self.stmt)
                self.revision = status(self.stmt.ptr, 5, 0)
                if arm in TABLE:
                    self.table = install(self.stmt, self.model, self.revision, targets)
                    require(self.table is not None)
        live = Ticket(EXECUTORS[rev % 2], self.stmt, gen, field)
        if arm == 'control':
            observed = None
        elif arm in TABLE:
            observed = self.old if arm == 'lost' else self.table
        else:
            observed = project(live, self.model, self.revision)
            require(observed is not None)
        return live, observed


def collect(limit=48):
    require(z.version() == b'3.49.1' and sqlite3.sqlite_version == '3.49.1')
    db, source, update = open_service()
    q, done = SimpleQueue(), SimpleQueue()
    worker = threading.Thread(target=serve, args=(q, done, source), daemon=True)
    records, actual = [], []
    programs = {arm: Program() for arm in ARMS}
    worker.start()
    try:
        require(receive(done) is True)
        for gen, block, rev, kind, values, field, sql, targets, cases, order in scenario(limit):
            if rev == 0:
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
                live, visible = programs[arm].register(db, command, arm, gen, rev, field, targets)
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
            records.append((gen, block, rev, kind, field, targets, cases, order, packets))
            actual.append((values, sql, outputs))
            if rev == 5:
                for p in programs.values():
                    p.close()
    finally:
        q.put(None)
        worker.join(timeout=30)
        require(not worker.is_alive())
        for p in programs.values():
            p.close()
        source.retire()
        update.retire()
        z.check(z.close(db))
    return records, actual


if __name__ == '__main__':
    require(not (HERE/'seal419b.json').exists())
    rows, actual = collect()
    seal = commit(rows, dict(outcomes=digest(actual), arms=list(ARMS), tasks=len(rows)*8,
                             sqlite=z.version().decode(), python=sys.version.split()[0]), 'seal419b.json')
    require(digest(actual) == seal['outcomes'])
    from score419b import evaluate
    summary = evaluate(rows, actual, seal)
    verify_or_write('results419b.json', summary)
    print(summary['cases'])
