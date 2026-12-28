"""Local numerical study. Write once, only with --write. No external traffic."""
from base64 import b64encode
from contextlib import closing
from itertools import product
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sqlite3
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from time import perf_counter_ns as now
import zlib

import capture282 as c
from capture282 import a, check, f, HERE, Call, Result, DispatchEvidence, QueueEvent
from phase_admission_cause import AdmissionCause, Decision
from phase_request_arrival import Seen
from phase_request_outcome_history import Note
from phase_request_source_alternatives import SourceAlternatives

OBS = HERE / 'observations285c.zb64'
OUT = HERE / 'outcomes285c.zb64'
ORDERS = ('', 'B', 'D', 'X', 'BBB', 'DDD', 'BDB', 'DBD', 'BXD', 'DXB')
ARMS = ('281e', '282', 'resolved', 'guarded')
PLAN = 'e7fdb47f7d79525729b6a4f5eb8c60e25a74cae9f70e34e70c9c3ba93abc5c67'


def pins():
    check(a.c.digest(HERE / 'PLAN285C.md') == PLAN)
    paths = (HERE / 'PLAN285C.md', Path(__file__), Path(c.__file__),
             a.LAB / 'phase_admission_cause.py')
    return c.pins() | {p.name:a.c.digest(p) for p in paths}


def encoded(data):
    raw = json.dumps(data, sort_keys=True, separators=(',', ':')).encode()
    return b64encode(zlib.compress(raw, 9)) + b'\n'


def save(path, doc):
    raw = encoded(doc)
    with path.open('xb') as fobj:
        fobj.write(raw)
    check(path.read_bytes() == raw)
    return a.pin(raw)


def schedule():
    rng = Random(2853)
    for block in range(8):
        cases = list(product((4096, 65536), (False, True), ORDERS))
        rng.shuffle(cases)
        for n, client, order in cases:
            yield block, n, client, order


class Comparison:
    def __init__(self, setup):
        self.admission = AdmissionCause(*setup)
        self.older = SourceAlternatives(*setup), DispatchEvidence(*setup)

    def estimate(self, at, q, receipts, notes, claims):
        # The live answer is obtained before the comparator runs.
        return self.admission.forecast(at, q, receipts, notes=notes, claims=claims)

    def compare(self, at, q, receipts, notes, claims, new):
        prior, current = self.older
        x = prior.estimate(at, q, receipts, notes=notes)
        y = current.estimate(at, q, receipts, notes=notes, claims=claims)
        return x.possible, y.possible, new[0].possible, new[1]

    def close(self, r, bit, batch, closed):
        self.older[0].close(r, bit, access_source=bit is not None)
        self.older[1].close(r, bit, access_source=bit is not None, closed=closed)
        self.admission.close(r, bit, access_source=bit is not None, decisions=batch,
                             closed=closed)
        check(not any(m.broken for m in (*self.older, self.admission)))
        return self.admission.cause


def receive(inbox, replies):
    while True:
        job = inbox.get()
        if job is None:
            return
        q, answer = job
        check(all(type(x) is int and 0 < x <= 63 for x in (*answer[0], answer[1])))
        replies.put((q.token, answer, now()))


def issue(model, q, receipts, notes, claims, incoming, replies):
    at = now()
    new = model.estimate(at, q, receipts, notes, claims)
    issued = now()
    incoming.put((q, new))
    masks = model.compare(at, q, receipts, notes, claims, new)
    token, received, got = replies.get(timeout=5)
    check(token == q.token and received == new and at <= issued <= got)
    return dict(at=at, issued=issued, got=got, masks=masks, answer=new)


def registration(db, other, q, mode):
    """Only the BEGIN on our own db is subject to the temporary local rule."""
    busy = mode in ('B', 'X')
    decisions = []

    def authorize(action, verb, _table, _name, _trigger):
        if action == sqlite3.SQLITE_TRANSACTION and verb == 'BEGIN':
            permitted = mode not in ('D', 'X')
            decisions.append((permitted, now()))
            return sqlite3.SQLITE_OK if permitted else sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    if busy:
        other.execute('BEGIN IMMEDIATE')
    db.set_authorizer(authorize)
    try:
        begin = now()
        try:
            db.execute('BEGIN IMMEDIATE')
        except sqlite3.DatabaseError as exc:
            code = exc.sqlite_errorcode
        else:
            code = sqlite3.SQLITE_OK
        end = now()
        check(len(decisions) == 1 and begin <= decisions[0][1] <= end)
        check(code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_AUTH, sqlite3.SQLITE_OK))
        check((code == sqlite3.SQLITE_OK) == db.in_transaction)
        allowed, stamp = decisions[0]
        record = Decision(q, allowed, stamp, now())
    finally:
        db.set_authorizer(None)
        if db.in_transaction:
            db.rollback()
        if other.in_transaction:
            other.rollback()
    return begin, end, record, code


def reading(path, work, ready, done):
    try:
        with closing(sqlite3.connect(path, cached_statements=0, timeout=0)) as db:
            while True:
                q = work.get()
                if q is None:
                    return
                claimed = now()
                ready.put((q, claimed))
                begin, value = now(), db.execute(c.SQL).fetchone()[0]
                end = now()
                done.put((begin, end, value))
    except Exception as exc:
        done.put(exc)


def sample(db, other, n, client, order, setup, incoming, replies, work, ready, done):
    rows, truth = [], []
    m = Comparison(setup)
    notes = receipts = ()
    for k, condition in enumerate((*order, 'S')):
        q = Call('r'+str(k), 'pending', 'POST', 0, c.OPEN)
        first = registration(db, other, q, condition)
        posted = now()
        row = issue(m, q, receipts, notes, (), incoming, replies)
        begin, end, record, actual = registration(db, other, q, condition)
        # Expose only the common service outcome. Never send actual to model.
        accepted = actual == sqlite3.SQLITE_OK
        r = Result(q.token, 'current' if accepted else q.before, 200 if accepted else 401, False)
        closed = now()
        cause = m.close(r, accepted, (record,), closed)
        last = registration(db, other, q, condition)
        rows.append(row | dict(posted=posted, q=q, evidence=record, result=r, closed=closed,
                               cause=cause))
        truth.append((begin, end, first[:2], last[:2], actual, first[3], last[3]))
        if client:
            receipts = (Seen(q.token, r.after, closed),)
            notes = (Note(q.token, q.before, r.after, closed, closed, accepted),)
    check(accepted)
    expected = n*(n+1)//2
    read = Call('read', 'current', 'GET', 0, c.CATALOG)

    def control():
        work.put(read)
        ready.get(timeout=5)
        begin, end, value = done.get(timeout=5)
        check(value == expected)
        return begin, end

    first = control()
    posted = now()
    work.put(read)
    received, claimed = ready.get(timeout=5)
    check(received is read)
    claim = QueueEvent(read, 'claimed', q.token, claimed, now())
    row = issue(m, read, receipts, notes, (claim,), incoming, replies)
    begin, end, value = done.get(timeout=5)
    check(value == expected)
    r = Result(read.token, 'current', 200, False)
    closed = now()
    cause = m.close(r, None, (), closed)
    last = control()
    rows.append(row | dict(posted=posted, q=read, evidence=claim, result=r, closed=closed,
                           cause=cause))
    truth.append((begin, end, first, last, value, expected, expected))
    return dict(rows=rows, client=client), truth


def capture():
    check(not OBS.exists() and not OUT.exists())
    stamp, setup = pins(), f.model()
    observations, ledger = [], []
    with TemporaryDirectory() as folder:
        from contextlib import ExitStack
        with ExitStack() as stack:
            workers = {}
            queues = (SimpleQueue(), SimpleQueue())
            sink = Thread(target=receive, args=queues, daemon=True)
            sink.start()
            try:
                for n in (4096, 65536):
                    path = Path(folder)/f'{n}.db'
                    c.initialise(path, n)
                    db, other = (stack.enter_context(closing(sqlite3.connect(
                        path, timeout=0, cached_statements=0))) for _ in range(2))
                    pipes = SimpleQueue(), SimpleQueue(), SimpleQueue()
                    worker = Thread(target=reading, args=(path, *pipes), daemon=True)
                    worker.start()
                    workers[n] = db, other, worker, pipes
                for block, n, client, order in schedule():
                    db, other, _, pipes = workers[n]
                    data, codes = sample(db, other, n, client, order, setup, *queues, *pipes)
                    observations.append(data)
                    ledger.append((block, n, client, order, codes))
            finally:
                queues[0].put(None)
                sink.join(timeout=5)
                for _, _, thread, pipes in workers.values():
                    pipes[0].put(None)
                    thread.join(timeout=5)
                    check(not thread.is_alive())
                check(not sink.is_alive())
    check(pins() == stamp and len(observations) == 320)
    digest = save(OBS, dict(rows=observations, pins=stamp, sqlite=sqlite3.sqlite_version))
    print(digest, save(OUT, dict(observations=digest, ledger=ledger)))


if __name__ == '__main__':
    check(sys.argv[1:] == ['--write'])
    capture()
