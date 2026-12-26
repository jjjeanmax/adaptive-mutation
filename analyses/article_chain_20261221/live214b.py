"""Owner restarts while the independent executor is between intake and use."""
from contextlib import closing
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory
import json
import sqlite3
import subprocess
import sys
import live209c as x
from live209c import Work, Grant, Link, select, p, t, check, HERE, now, digest
from phase_request_live_attempt import PendingUse


def pins():
    return dict(previous=x.pins(), trial=digest(Path(__file__)),
                plan=digest(HERE/'PLAN214B.md'), owner=digest(HERE/'owner214b.py'),
                observer=digest(p.LAB/'phase_request_live_attempt.py'))


def restore(raw):
    if type(raw) is not list or len(raw) != 4 or type(raw[0]) is not list or len(raw[0]) != 6:
        return None
    return Grant(Work(*raw[0]), *raw[1:])


class Executor:
    """One local thread. Active identities stay here during owner restart."""

    def __init__(self):
        self.slots = {}
        self.log = []
        self.ordinal = 0

    def begin(self, k, values):
        check(k not in self.slots)
        self.ordinal += 1
        attempt = object()
        terms = iter(values)
        partial = next(terms)
        self.slots[k] = (attempt, self.ordinal, partial, terms)
        self.log.append(['begin', k, self.ordinal, now(), partial])
        return attempt

    def finish(self, k):
        _, number, partial, terms = self.slots.pop(k)
        value = sum(terms, partial)
        self.log.append(['end', k, number, now(), value])

    def use(self, k, receipt, initial, current, ticket, visible):
        slot = self.slots.get(k) if visible else None
        attempt = slot[0] if slot else None
        at = now()
        old = select(x.work(k), receipt.opened, receipt, initial, current, at, trusted=True)
        new = ticket.take(current, attempt, at, trusted=True)
        used = now()
        self.log.append(['check', k, slot[1] if slot else None, used, new.phases])
        replay = ticket.take(current, attempt, now(), trusted=True)
        return at, used, old, new, replay


def block(root, index, models, db):
    kinds = ['active', 'finished', 'replaced', 'missing', 'torn', 'blind'] * 4
    Random(270214 + index).shuffle(kinds)
    cli = [sys.executable, '-B', '-E', '-S', str(HERE/'owner214b.py')]
    expected = [Grant(x.work(k), 'result', 1, True) for k in range(24)]
    engine = Executor()
    pending = []
    with subprocess.Popen(cli+['open', str(root)], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True) as owner:
        try:
            print(json.dumps(expected), file=owner.stdin, flush=True)
            before = json.loads(owner.stdout.readline())
            grants = [restore(g) for g in before[-1]]
            check(grants == expected)
            for k, grant in enumerate(grants):
                stream, receipt, values = x.issue(db, models, k)
                attempt = engine.begin(k, values)
                ticket = PendingUse(attempt, grant, receipt.opened, receipt)
                pending.append((stream, receipt, values, ticket))
            stop = now()
        finally:
            if owner.poll() is None:
                print('stop', file=owner.stdin, flush=True)
    stopped = now()
    check(owner.returncode == 0)
    # No completion notifications to the owner or the estimator.
    for k, kind in enumerate(kinds):
        if kind in ('finished', 'replaced'):
            engine.finish(k)
        if kind == 'replaced':
            engine.begin(k, pending[k][2])
        path = root / f'{k}.json'
        if kind == 'missing':
            path.unlink()
        if kind == 'torn':
            path.write_bytes(path.read_bytes()[:8])
    launch = now()
    after = json.loads(subprocess.check_output(cli+['recover', str(root)], timeout=15))
    recovered = now()
    rows = []
    for k, (stream, receipt, values, ticket) in enumerate(pending):
        picked = engine.use(k, receipt, grants[k], restore(after[-1][k]), ticket, kinds[k]!='blind')
        if k in engine.slots:
            engine.finish(k)
        check(stream.close((Link('metric', 'line'),), now(), {'metric': 200}, verified=True))
        rows.append((k, receipt, values, *picked))
    check(not engine.slots)
    return dict(before=before[1:], after=after[1:], exit_code=owner.returncode,
                distinct_pid=before[0]!=after[0], timing=[stop,stopped,launch,recovered],
                kinds=kinds, rows=rows, ledger=engine.log)


def capture():
    stamp = pins()
    models = p.build()
    records = []
    with closing(sqlite3.connect(':memory:')) as db:
        with db:
            x.b.provision(db)
        for i in range(4):
            with TemporaryDirectory(prefix='owner214-') as name:
                records.append(block(Path(name), i, models, db))
    check(stamp == pins())
    return dict(pins=stamp, blocks=t.coded(records))


if __name__ == '__main__':
    check(sys.argv[1:] == ['--write'] and not (HERE/'live214b.json').exists())
    t.save('live214b', capture(), sys.argv[1:])
