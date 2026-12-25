"""Local receiver experiment. Dummy SQLite rows and multiprocessing pipes only.

Run in a new directory. No socket, network, external service or incident input.
Only the receiver's dedicated reporting pipe identifies it to the observer.
"""
import gzip
from multiprocessing.connection import wait
import os
from pathlib import Path
import sys

from collect130 import (FUNCTIONS, SystemRandom, clock, digest, get_context, pack,
                        pull, require, table, token_hex)


def visible(row):
    k, v = row
    if type(v) is bytes:
        return (k, 'bytes', v.hex())
    if type(v) is str:
        return (k, 'text', v)
    require(type(v) is int, 'payload format')
    return (k, 'integer', v)


def effects(row):
    """What the observed value alone supports under the five declared functions."""
    label, kind, value = row
    if kind == 'text':
        return ['constant'] if value == 'from_a_to_b' else []
    if kind == 'bytes':
        return ['contents'] if len(value) == 32 else []
    if kind != 'integer':
        return []
    matches = []
    if value == len(label):
        matches.append('length')
    if value == 1:
        matches.append('present')
    if value == int(label == 'K0000'):
        matches.append('first_key')
    return matches


def receive(data, trace, audit):
    db = table(True)
    try:
        # The coordinator checks the identity against the process it started.
        audit.send(os.getpid())
        while (item := data.recv()) is not None:
            arrived = clock()
            ref, monitored, rows = item
            sample = visible(rows[0] if rows[0][0] == 'K0000' else rows[-1])
            if monitored:
                trace.send((ref, arrived, sample))
            # Pull independent evidence from the receiver's committed table.
            with db:
                db.execute('DELETE FROM sink')
                db.executemany('INSERT INTO sink(k,v) VALUES(?,?)', rows)
            committed = clock()
            stored = [visible(row) for row in db.execute('SELECT k,v FROM sink ORDER BY k')]
            audit.send(dict(ref=ref, received=arrived, committed=committed,
                            first=stored[0], last=stored[-1],
                            count=len(stored), digest=digest(stored)))
    finally:
        db.close()


def sender(control, outputs):
    db = table(True)
    try:
        while (item := control.recv()) is not None:
            ref, monitored, n, fn_index, route = item
            function = FUNCTIONS[fn_index]
            start = clock()
            cursor = db.execute('SELECT k,body FROM source ORDER BY rowid LIMIT ?', (n,))
            initial = cursor.fetchone()
            a = [(initial[0], function(initial))]
            # No address or claimed function is encoded in the transmitted record.
            outputs[route[0]].send((ref, monitored, a))
            sent_first = clock()
            if n > 1:
                b = [(r[0], function(r)) for r in cursor]
                outputs[route[1]].send((ref, monitored, b))
            sent_all = clock()
            control.send([ref, start, sent_first, sent_all])
        for connection in outputs:
            connection.send(None)
    finally:
        db.close()


def observer(control, channels):
    while (item := control.recv()) is not None:
        # The enrolled recipient is the expected one. The route actually used
        # by the sender, mode of rerouting and handler are never sent here.
        ref, expected, count = item
        control.send(clock())
        reports = []
        for _ in range(count):
            ready = wait(channels, timeout=30)
            if not ready:
                raise TimeoutError('no receiver message')
            pipe = ready[0]
            key, arrival, sample = pipe.recv()
            received = clock()
            require(key == ref, 'crossed receipt')
            actual = channels.index(pipe)
            inferred = effects(sample)
            result = actual == expected
            issued = clock()
            # This local consumer measures when this particular answer is usable.
            reports.append(dict(ref=key, channel=actual, sample=sample, effects=inferred,
                                match=result, arrival=arrival, seen=received, issued=issued))
            reports[-1]['delivered'] = clock()
        control.send(reports)


def cases(rng):
    design = []
    for h in range(5):
        for owner in range(3):
            for rep in range(20):
                other = (owner + 1 + rep % 2) % 3
                for route in ((owner,), (other,), (owner, owner), (other, other),
                              (owner, other), (other, owner)):
                    design.append((h, owner, route, rep))
    # In each stratum, include each order five times for each alternate.
    order = {}
    for h, owner, route, rep in design:
        key = h, owner, route, rep % 2
        if key not in order:
            order[key] = [False, True] * 5
            rng.shuffle(order[key])
    rng.shuffle(design)
    for h, owner, route, rep in design:
        yield h, owner, route, rep, order[h, owner, route, rep % 2].pop()


def collect(folder):
    ctx = get_context('spawn')
    task, response = ctx.Pipe()
    plan, observe = ctx.Pipe()
    data = [ctx.Pipe(duplex=False) for _ in range(3)]
    sensors = [ctx.Pipe(duplex=False) for _ in range(3)]
    archives = [ctx.Pipe(duplex=False) for _ in range(3)]
    receivers = [ctx.Process(target=receive, args=(data[i][0], sensors[i][1], archives[i][1]))
                 for i in range(3)]
    workers = receivers + [ctx.Process(target=sender, args=(response, [x[1] for x in data])),
                           ctx.Process(target=observer, args=(observe, [x[0] for x in sensors]))]
    folder.mkdir(exist_ok=False)
    try:
        for p in workers:
            p.start()
        identifiers = [pull(channel[0]) for channel in archives]
        require(len(set(identifiers)) == 3 and identifiers == [p.pid for p in receivers],
                'private archive pipes must belong to distinct receiver processes')
        with gzip.open(folder / 'seen.jsonl.gz', 'xb', compresslevel=3) as out, \
                gzip.open(folder / 'truth.jsonl.gz', 'xb', compresslevel=3) as truth:
            for h, owner, route, rep, first in cases(SystemRandom()):
                n = 1 if len(route) == 1 else 256
                records = []
                for measured in (first, not first):
                    ref = token_hex(12)
                    if measured:
                        at = clock()
                        plan.send((ref, owner, len(route)))
                        ready = pull(plan)
                    task.send((ref, measured, n, h, route))
                    if measured:
                        observed = pull(plan)
                        out.write(pack(dict(ref=ref, expected=owner, prepared=at,
                                            ready=ready, replies=observed)) + b'\n')
                    dispatch = pull(task)
                    require(dispatch[0] == ref, 'unpaired source')
                    evidence = []
                    for process in route:
                        fact = pull(archives[process][0])
                        require(fact['ref'] == ref, 'unpaired receiver')
                        evidence.append(dict(fact, receiver=process))
                    records.append(dict(ref=ref, measured=measured, start=dispatch[1],
                                        sent_first=dispatch[2], sent_all=dispatch[3],
                                        receipts=evidence))
                truth.write(pack(dict(owner=owner, handler=h, n=n, planned_route=route,
                                      rep=rep, runs=records)) + b'\n')
        task.send(None)
        plan.send(None)
        for p in workers:
            p.join(30)
            require(p.exitcode == 0, 'nonzero worker exit')
    finally:
        for p in workers:
            if p.is_alive():
                p.terminate()
                p.join(5)


if __name__ == '__main__':
    collect(Path(sys.argv[1]))
