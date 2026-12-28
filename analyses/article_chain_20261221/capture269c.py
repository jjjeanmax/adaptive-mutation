"""Local paired retries. Two delivered copies, at most one materialized input.

The last delivery in 'committed' is an idempotent duplicate, not a second
write. Loss of a reply is injected at the local reply channel. An independent
read-only connection reads the resulting value only after both predictions.
"""
from base64 import b64encode
from contextlib import closing
from itertools import product
import json
from pathlib import Path
import random
import sqlite3
import sys
from time import perf_counter_ns as now
import zlib

import capture268c as t
from phase_request_materialized_input import Entry, Ledger, Retry, compare


DEST = t.HERE / 'records269c.zb64'
CASES = ('rollback', 'committed', 'restored', 'ack_lost')
MODES = ('clean', 'incomplete', 'late', 'foreign', 'revision', 'coherent_error')
DB = 'file:local269c?mode=memory&cache=shared'
DATA = tuple(range(1, 257))
REV = 7


def schedule():
    cases = list(product(CASES, CASES, MODES, (1, 2), range(4)))
    random.Random(269).shuffle(cases)
    return cases


def scope(task):
    return ('session', str(task), 'subtotal', 'dataset', 'v1', 'receiver')


def deliver(db, task, case, n):
    start = now()
    value = sum(x*x for x in DATA)
    db.execute('BEGIN IMMEDIATE')
    inserted = db.execute('INSERT OR IGNORE INTO inputs VALUES(?,?,?,?)',
                          (task, REV, n, value)).rowcount
    abort = case == 'rollback' or (n == 1 and case != 'committed')
    db.execute('ROLLBACK' if abort else 'COMMIT')
    finished = now()
    # Separate local handoff. Failure is explicit and occurs after commit.
    lost = case == 'ack_lost' and n == 2
    replies = []
    if not lost:
        replies.append(n)
    result = ('duplicate' if not inserted else 'rollback' if abort
              else 'commit' if replies else 'ack_lost')
    return start, finished, result, now()


def message(task, rows, mode):
    source = 3-task if mode == 'foreign' else task
    key = scope(source)
    rev = REV-1 if mode == 'revision' else REV
    events = []
    for i, (_, _, outcome, at) in enumerate(rows[source], 1):
        if mode == 'coherent_error' and i == 2:
            outcome = 'commit' if outcome == 'rollback' else 'rollback'
        if mode == 'coherent_error' and i == 1:
            outcome = 'rollback'
        if outcome != 'duplicate':
            events.append((key, rev, i, str(i), outcome, at))
    withheld = events.pop() if mode in ('late', 'incomplete') else None
    prefix = tuple(Entry(*e, now()) for e in events)
    seen = now()
    return Ledger(key, rev, seen, seen + 250_000_000, withheld is None, prefix), withheld


def trial(config):
    a, b, mode, first, replicate = config
    order = first, 3-first
    mask = 8 | (replicate % 2)
    with (closing(sqlite3.connect(DB, uri=True, isolation_level=None)) as db,
          closing(sqlite3.connect(DB, uri=True, isolation_level=None)) as reader):
        reader.execute('PRAGMA query_only=ON')
        db.execute('CREATE TABLE inputs(task,revision,attempt,value,PRIMARY KEY(task,revision))')
        rows = {task: [] for task in order}
        for n in (1, 2):
            for task in order:
                rows[task].append(deliver(db, task, (a, b)[task-1], n))
        observations = []
        for task in order:
            ledger, withheld = message(task, rows, mode)
            current = Retry(scope(task), REV, '3', now(), now())
            cut = now()
            answer = compare(ledger, current, cut, mask)
            issued = now()
            late = Entry(*withheld, now()) if mode == 'late' else None
            observations.append(dict(task=task, deliveries=rows[task], ledger=ledger,
                                     current=current, mask=mask, cut=cut, answer=answer,
                                     issued=issued, late=late))
        before = now()
        truth = list(reader.execute('SELECT * FROM inputs ORDER BY task'))
        return dict(case=config, observations=observations, read=before, truth=truth, end=now())


def capture():
    files = (Path(__file__), t.HERE/'PLAN269.md',
             t.a.LAB/'phase_request_materialized_input.py')
    pins = {f.name: t.a.c.digest(f) for f in files}
    return dict(pins=pins, runs=[trial(c) for c in schedule()],
                sqlite=sqlite3.sqlite_version, phase=None, corporate=None)


if __name__ == '__main__':
    t.check(sys.argv[1:] == ['--record'] and not DEST.exists())
    raw = json.dumps(capture(), sort_keys=True, separators=(',', ':')).encode('ascii')
    packed = b64encode(zlib.compress(raw, 9)) + b'\n'
    t.check(len(packed) < 1_000_000)
    with DEST.open('xb') as entry:
        entry.write(packed)
    print(t.a.c.digest(DEST))
