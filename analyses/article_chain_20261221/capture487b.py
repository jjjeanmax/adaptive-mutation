"""Short local numerical queue exercises, without launching processes."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from itertools import product
import json
from pathlib import Path
from queue import Queue, SimpleQueue
from random import Random
import sqlite3
import sys
from threading import Event
from time import perf_counter_ns as now, sleep

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments/article2-attack-state-lab-v02'
sys.path[:0] = [str(HERE), str(LAB)]
from channel368 import commit, digest, require
from capture486b import transaction
from phase_handoff487b import Lifetime

MODES = ('single', 'relay', 'queued', 'fork', 'copy', 'cache')
STARTS = ('near', 'later')
RULES = ('empty', 'root', 'released')
N, LIMIT = 12, 250_000_000


class Number:
    def __init__(self, value):
        self.value = value


def trial(mode, when, x):
    jobs, receipts, paused = Queue(), SimpleQueue(), SimpleQueue()
    start, other, go = Event(), Event(), Event()
    cache = []
    end = Lifetime()
    owner, side = object(), object()
    count = 2 if mode == 'fork' else 1

    def send(key, kind, value):
        jobs.put((key, kind, value))

    def publish(key, kind):
        data = Number(x)
        end.subscribe(key, data)
        send(key, kind, data)

    def serve(key, kind, data):
        if kind == 'stop':
            return 'stop'
        if kind == 'other':
            start.set()
            require(other.wait(10))
            return transaction(data.value, 7, 13)
        if jobs.empty():
            end.signal(key, 'empty')
        if kind == 'root' and mode != 'single':
            if mode == 'cache':
                cache.append(data)
            if mode == 'fork':
                send(key, 'left', data)
                send(key, 'right', data)
            else:
                send(key, 'middle', Number(data.value) if mode == 'copy' else data)
            end.signal(key, 'root')
            return 'sent'
        elif kind == 'middle':
            send(key, 'left', data)
        else:
            paused.put(1)
            require(go.wait(10))
            # The observer never sees the value, commit stamps or read signal.
            result = transaction(data.value, 3, 7) if kind == 'right' else transaction(data.value, 2, 1)
            receipts.put(result)
            if kind == 'root':
                end.signal(key, 'root')

    def worker():
        while True:
            status = serve(*jobs.get(timeout=10))
            if status == 'stop':
                return
            if mode == 'queued' and status == 'sent':
                paused.put(1)
                require(go.wait(10))

    def observe():
        while len(end.stamps) < len(RULES):
            end.apply()
        require(end.subscribed(side) and not end.subscribed(owner))
        return {k: end.stamps[owner, k] for k in RULES}

    def reader():
        records = [receipts.get(timeout=10) for _ in range(count)]
        available = now()
        if when == 'later':
            sleep(.015)
        edge = now()
        read = x+1
        return records, read, available, edge, now()

    with ThreadPoolExecutor(max_workers=5) as pool:
        # A separate ordinary queue entry with the very same number remains live.
        publish(side, 'other')
        sibling = pool.submit(lambda: serve(*jobs.get(timeout=10)))
        try:
            require(start.wait(10))
            publish(owner, 'root')
            watcher = pool.submit(observe)
            reading = pool.submit(reader)
            workers = [pool.submit(worker) for _ in range(1 if mode == 'queued' else 2)]
            for _ in range(count):
                paused.get(timeout=10)
            pause = now()
            sleep(.008)
            release = now()
            go.set()
            records, read, available, edge, finish = reading.result(10)
            if cache:
                sleep(.260)
                cache.clear()
            stamps = watcher.result(10)
        finally:
            go.set()
            other.set()
            for _ in range(2):
                send(None, 'stop', None)
        value, _, _ = sibling.result(10)
        for w in workers:
            require(w.result(10) is None)
    records.sort()
    data = (mode, when, x, value, read, [v for v, _, _ in records])
    times = ([(a, b) for _, a, b in records], pause, release, available, edge, finish, stamps)
    return data, times


def capture(smoke):
    rng = Random(48702)
    docs = []
    for _ in range(1 if smoke else N):
        design = list(product(MODES, STARTS))
        rng.shuffle(design)
        for mode, when in design:
            docs.append(trial(mode, when, rng.randrange(1, 1_000_000)))
    return docs, [digest(r) for r, _ in docs], [digest(t) for _, t in docs]


def score(docs, pins, ticks):
    outcomes, schedule = defaultdict(Counter), defaultdict(Counter)
    periods = defaultdict(list)
    for (record, clock), pin, tick in zip(docs, pins, ticks, strict=True):
        require(digest(record) == pin and digest(clock) == tick)
        mode, when, x, neighbor, read, values = record
        spans, pause, release, available, edge, finish, stamps = clock
        expected = [2*x+1] + ([3*x+7] if mode == 'fork' else [])
        require(values == expected and read == x+1 and neighbor == 7*x+13)
        require(len(spans) == len(values) and all(0 < a <= b for a, b in spans))
        lo = max(a for a, _ in spans)
        hi = max(b for _, b in spans)
        require(pause+8_000_000 <= release <= lo <= hi <= available <= edge <= finish)
        require(set(stamps) == set(RULES))
        prefix = mode+'/'+when
        schedule[prefix].update(n=1, writes=len(values), read=1, retained=1)
        periods[prefix+'/slack'].append(edge-hi)
        for k, stamp in stamps.items():
            ok = hi <= stamp < lo+LIMIT
            outcomes[prefix+'/'+k].update(n=1, early=int(stamp < lo), uncertain=int(lo <= stamp < hi),
                    ok=int(ok), late=int(stamp >= lo+LIMIT), before=int(ok and stamp < edge),
                    after=int(ok and stamp >= edge), before_release=int(stamp < release))
            periods[prefix+'/'+k].append(stamp-hi)

    def summary(v):
        a = sorted(v)
        return [len(a), a[0], a[(len(a)-1)//2], a[(len(a)*95-1)//100], a[-1]]

    return dict(observed=schedule, retire=outcomes, ns={k: summary(v) for k, v in periods.items()})


def audit(doc, count):
    require(len(doc['observed']) == 12 and len(doc['retire']) == 12*len(RULES))
    require(len(doc['ns']) == 12*(len(RULES)+1))
    for mode, when in product(MODES, STARTS):
        prefix = mode+'/'+when
        row = doc['observed'][prefix]
        require(row['read'] == row['retained'] == row['n'] == count)
        require(row['writes'] == count*(1+(mode == 'fork')))
        for name in (*RULES, 'slack'):
            key = prefix+'/'+name
            n, *v = doc['ns'][key]
            require(n == count and v == sorted(v))
            if name == 'slack':
                require(v[0] >= 0)
                continue
            t = doc['retire'][key]
            require(min(t.values()) >= 0 and t['n'] == count ==
                    sum(t[j] for j in ('early', 'ok', 'uncertain', 'late')))
            require(t['before']+t['after'] == t['ok'] and t['before_release'] <= t['early'])


def load(name):
    return json.loads((HERE/name).read_bytes())


def main():
    require(sys.argv[1:] in (['--audit'], ['--smoke'], ['--verify'], ['--collect']))
    name = 'seal487b.json'
    result = HERE/'results487b.json'
    mode = sys.argv[1]
    create, smoke = mode == '--collect', mode == '--smoke'
    if mode == '--audit':
        saved = load(result.name)
        require(saved['seal'] == load(name))
        audit(saved, N)
        return
    if create:
        require(not result.exists() and not (HERE/name).exists())
    docs, pins, ticks = capture(smoke)
    seal = {}
    if not smoke:
        meta = dict(modes=list(MODES), starts=list(STARTS), rules=list(RULES), n=N,
                    clock=digest(ticks), python=sys.version.split()[0], sqlite=sqlite3.sqlite_version)
        seal = commit(pins, meta, name) if create else load(name)
        require(seal['observations'] == digest(pins) and seal['blocks'] == len(pins) == N*12)
        require(all(seal[k] == meta[k] for k in ('modes', 'starts', 'rules', 'n')))
        require(not create or seal['clock'] == meta['clock'])
    doc = dict(seal=seal, **score(docs, pins, ticks))
    audit(doc, 1 if smoke else N)
    if smoke:
        print('Technical checks passed', len(docs))
        return
    if create:
        with result.open('x', encoding='utf8', newline='\n') as f:
            json.dump(doc, f, sort_keys=True, separators=(',', ':'))
            f.write('\n')
    saved = load(result.name)
    audit(saved, N)
    require(saved['seal'] == seal and saved['observed'] == doc['observed'])
    require(not create or saved == doc)
    print('487B inputs, arithmetic and subscriptions match. Clocks and races vary.')


if __name__ == '__main__':
    main()
