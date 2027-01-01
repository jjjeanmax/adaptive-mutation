"""Passive two-slot completion trial on loopback IPC and in-memory SQLite."""
from collections import Counter
import json
import multiprocessing as mp
from pathlib import Path
from random import Random
import sqlite3
import sys
import threading
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from channel368 import commit, digest, require
from phase_remote_completion439 import Execution, Head, Completion
from phase_quiescence422 import Quiescence


METHODS = ('sender', 'handler', 'first', 'group', 'direct', 'snapshot', 'lost', 'unknown')
KINDS = ('write', 'handoff', 'twice', 'cancel')
LIMIT = 250_000_000


def keys(n):
    return (Execution(1, 1, n), Execution(1, 2, n))


def schedule(blocks):
    rng = Random(43902)
    plan = []
    for _ in range(blocks):
        for kind in rng.sample(KINDS, 4):
            plan.append((kind, rng.randrange(2), rng.randrange(1, 2**30)))
    return plan


def service(control, feed, plan):
    # Only the sender and this worker exchange scheduling signals.
    db = sqlite3.connect(':memory:', isolation_level=None)
    db.create_function('stamp', 0, now)
    db.executescript("""
        PRAGMA temp_store=MEMORY;
        CREATE TABLE heads(slot INTEGER, gen INTEGER, step INTEGER, ended INTEGER,
                           PRIMARY KEY(slot,gen));
        CREATE TABLE writes(slot INTEGER, gen INTEGER, amount INTEGER,
                            PRIMARY KEY(slot,gen));
        CREATE TABLE cancels(slot INTEGER, gen INTEGER, PRIMARY KEY(slot,gen));
        CREATE TABLE log(seq INTEGER PRIMARY KEY, slot INTEGER, gen INTEGER,
                         kind TEXT, amount INTEGER, tick INTEGER);
        CREATE TRIGGER wrote AFTER INSERT ON writes BEGIN
          INSERT INTO log(slot,gen,kind,amount,tick)
          VALUES(NEW.slot,NEW.gen,'write',NEW.amount,stamp());
        END;
        CREATE TRIGGER cancelled AFTER INSERT ON cancels BEGIN
          INSERT INTO log(slot,gen,kind,amount,tick)
          VALUES(NEW.slot,NEW.gen,'cancel',NULL,stamp());
        END;
    """)
    sql = db.execute

    def advance(key, step, transfer, amount):
        sql('BEGIN')
        nxt = step + int(transfer)
        changed = sql('UPDATE heads SET step=?,ended=? WHERE slot=? AND gen=? AND step=? AND ended=0',
                      (nxt, int(not transfer), key.slot, key.generation, step)).rowcount
        require(changed == 1)
        if not transfer:
            if amount is None:
                sql('INSERT INTO cancels VALUES(?,?)', (key.slot, key.generation))
            else:
                sql('INSERT INTO writes VALUES(?,?,?)', (key.slot, key.generation, amount))
        db.commit()
        feed.send(('delta', Head(key, nxt, not transfer)))
        # Read back the committed head. No contents or effect timestamps on feed.
        s, ended = sql('SELECT step,ended FROM heads WHERE slot=? AND gen=?',
                       (key.slot, key.generation)).fetchone()
        feed.send(('snapshot', Head(key, s, bool(ended))))

    for n, (kind, side, value) in enumerate(plan, 1):
        a, b = keys(n)[::1-2*side]
        require(control.recv() == n)
        feed.send(('begin', n))
        for key in keys(n):
            sql('INSERT INTO heads VALUES(?,?,1,0)', (key.slot, n))
            feed.send(('handler', key))
        if n > 1:
            for k in keys(n-1):
                step, = sql('SELECT step FROM heads WHERE slot=? AND gen=? AND ended=1',
                            (k.slot, k.generation)).fetchone()
                feed.send(('replay', Head(k, step, True)))
        advance(a, 1, False, value + a.slot)
        control.send(n)
        require(control.recv() == ('closed', n))
        feed.send(('close', n))
        depth = {'handoff': 1, 'twice': 2}.get(kind, 0)
        for step in range(1, depth+1):
            advance(b, step, True, None)
        advance(b, depth+1, False, None if kind == 'cancel' else value+b.slot)
        feed.send(('end', n))
    feed.send(None)
    feed.close()
    # Keep the independent recipient audit in RAM until forecasts are sealed.
    require(control.recv() == 'audit')
    control.send((sql('SELECT * FROM log ORDER BY seq').fetchall(),
                  sql('SELECT * FROM writes ORDER BY gen,slot').fetchall(),
                  sql('SELECT * FROM cancels ORDER BY gen,slot').fetchall()))
    db.close()
    control.close()


def observe(feed, results):
    # A single passive consumer, with no plan, write contents, trigger log or clock of origin.
    trackers = {m: Completion() for m in METHODS[4:]}
    handler = Quiescence()
    closed = False
    current = 0
    while True:
        event = feed.recv()
        if event is None:
            return
        op, item = event
        if op == 'begin':
            require(item == current+1)
            current = item
            job = keys(current)
            closed = False
            seen = set()
            first = {m: [None, None] for m in METHODS}
            replay = Counter()
            for k in job:
                handler.begin(k.slot, current, contained=True)
                handler.submit(k.slot, current, 0)
                for m, t in trackers.items():
                    t.begin(k, complete=m!='unknown')
        elif op == 'handler':
            handler.done(item.slot, current, 0)
        elif op == 'replay':
            for m, t in trackers.items():
                if m != 'lost':
                    replay[m] += int(t.observe(item, snapshot=m=='snapshot'))
        elif op == 'close':
            require(item == current and not closed)
            closed = True
            for k in job:
                handler.seal(k.slot, current, admission_closed=True)
                for t in trackers.values():
                    t.close(k)
        elif op == 'delta':
            seen.add(item.execution)
            trackers['direct'].observe(item)
            trackers['unknown'].observe(item)
        elif op == 'snapshot':
            trackers['snapshot'].observe(item, snapshot=True)
        else:
            require(op=='end' and item==current and closed)
            results.append((first, dict(replay)))
            continue
        flags = {m: tuple(t.retired(k) for k in job) for m,t in trackers.items()}
        flags.update(sender=(closed,)*2, handler=tuple(handler.idle(k.slot, current) for k in job),
                     first=tuple(closed and k in seen for k in job),
                     group=(all(flags['direct']),)*2)
        for m in METHODS:
            for j, flag in enumerate(flags[m]):
                if flag and first[m][j] is None:
                    first[m][j] = now()
        if op == 'close':
            first['at_close'] = {m: tuple(flags[m]) for m in METHODS}


def run(plan, smoke):
    ctx = mp.get_context('spawn')
    control, other = ctx.Pipe()
    sink, feed = ctx.Pipe(duplex=False)
    worker = ctx.Process(target=service, args=(other, feed, plan))
    worker.start()
    other.close()
    feed.close()
    forecasts = []
    consumer = threading.Thread(target=observe, args=(sink, forecasts))
    consumer.start()
    closes = []
    try:
        for i in range(1, len(plan)+1):
            control.send(i)
            require(control.recv() == i)
            closes.append(now())
            control.send(('closed', i))
        consumer.join()
        require(len(forecasts)==len(plan))
        hashes = [digest((k, f, t)) for k, f, t in zip(plan, forecasts, closes, strict=True)]
        seal = None if smoke else commit(hashes, dict(executions=2*len(plan),
             sqlite=sqlite3.sqlite_version, python=sys.version.split()[0]), 'seal439b.json')
        control.send('audit')
        audit = control.recv()
    finally:
        control.close()
        sink.close()
        worker.join()
    require(worker.exitcode==0)
    return seal, score(plan, forecasts, closes, audit)


def score(plan, forecasts, closes, audit):
    log, writes, cancels = audit
    require(len(log)==2*len(plan))
    required_writes, required_cancels = [], []
    buckets = {kind: {m: Counter() for m in METHODS} for kind in ('all', *KINDS)}
    delays = {m: [] for m in METHODS}
    gaps = []
    for n, ((kind, side, value), (out, replay), closed) in enumerate(
            zip(plan, forecasts, closes, strict=True), 1):
        times = []
        for j, slot in enumerate((side+1, 2-side)):
            i = 2*(n-1)+j
            item = log[i]
            canceled = j==1 and kind=='cancel'
            amount = None if canceled else value+slot
            require(item[:5] == (i+1,slot,n,'cancel' if canceled else 'write',amount))
            times.append(item[5])
            if canceled:
                required_cancels.append((slot,n))
            else:
                required_writes.append((slot,n,amount))
        require(times[0] < closed < times[1])
        gaps.append(times[1]-closed)
        for m in METHODS:
            fast, slow = out[m][::1-2*side]
            a, b = out['at_close'][m][::1-2*side]
            entry = Counter(pairs=1, close_pair=int(a and not b), close_early=int(b),
                            replay_accepted=replay.get(m, 0), early=0, timely=0, absent=0,
                            late=0, issued=0, early_side=0, late_side=0)
            for k, (t, ref) in enumerate(((fast, closed), (slow, times[1]))):
                if t is None:
                    entry['absent'] += 1
                    continue
                entry['issued'] += 1
                d = t-ref
                delays[m].append(d)
                if d < 0:
                    entry['early'] += 1
                elif d < LIMIT:
                    entry['timely'] += 1
                    entry['late_side' if k else 'early_side'] += 1
                else:
                    entry['late'] += 1
            entry['both_timely'] = int(entry['timely']==2)
            entry['separated_in_time'] = int(a and not b and entry['timely']==2
                                             and fast < times[1])
            entry['received_before_second'] = int(fast is not None and closed<=fast<times[1])
            for group in ('all',kind):
                buckets[group][m].update(entry)
    require(set(writes)==set(required_writes) and set(cancels)==set(required_cancels)
            and len(writes)+len(cancels)==len(log))

    def measure(xs):
        a = sorted(xs)
        return [a[0], a[(len(a)-1)//2], a[(95*len(a)-1)//100], a[-1]] if a else []

    return dict(counters=buckets, writes=len(writes), cancels=len(cancels),
                percentiles=[0,50,95,100], gap_ns=measure(gaps),
                received_minus_reference_ns={m: measure(t) for m,t in delays.items()})


def main():
    require(sys.argv[1:] in (['--smoke'], ['--collect']))
    smoke = sys.argv[1]=='--smoke'
    seal, totals = run(schedule(2 if smoke else 24), smoke)
    if not smoke:
        with (HERE/'results439b.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(dict(seal=seal, **totals), f, sort_keys=True, indent=1)
            f.write('\n')
    print(totals['writes'], totals['cancels'], totals['counters']['all']['direct'])


if __name__ == '__main__':
    main()
