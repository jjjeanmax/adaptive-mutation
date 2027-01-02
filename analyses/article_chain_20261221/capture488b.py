"""Numerical CPython event-loop study. No I/O handlers or subprocesses."""
import asyncio
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextvars import Context
from itertools import product
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sqlite3
import sys
from threading import Event
from time import perf_counter_ns as now, sleep
from weakref import ref

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments/article2-attack-state-lab-v02'
sys.path[:0] = [str(HERE), str(LAB)]
from channel368 import commit, digest, require
from capture486b import transaction
from phase_schedule488b import CURRENT, Scheduled

MODES = ('single', 'paused', 'child', 'copy', 'cache', 'chain', 'detached', 'background')
STARTS = ('near', 'later')
RULES = ('root', 'tasks', 'released', 'scope')
N, LIMIT = 8, 250_000_000


class Number:
    def __init__(self, value):
        self.x = value


def run(mode, start, x, tracked, pool):
    notices, results = SimpleQueue(), SimpleQueue()
    owner, side = object(), object()
    ready, active = Event(), Event()
    loop = Scheduled(notices.put if tracked else None)
    held, extra, scheduled = [], [], []
    keys = (owner, side)
    retained = {k: set(keys) for k in RULES}
    expected = 1 if mode == 'single' else 2
    received = loop.create_future()
    stop_side = loop.create_future()

    def observer():
        stamps = {}
        active.set()
        while len(stamps) < len(RULES):
            key, rule = notices.get(timeout=5)
            require(key is owner and key in retained[rule])
            retained[rule].remove(key)
            stamps[rule] = now()
        return stamps

    def reader():
        ready.set()
        writes = [results.get(timeout=5) for _ in range(expected)]
        at = now()
        if start == 'later':
            sleep(.015)
        edge = now()
        # Derive the check from the last delivered value, not the input.
        last = writes[-1][0]
        check = ((last-1)//2 if len(writes)==1 else (last-7)//3)+1
        return writes, check, at, edge, now()

    def launch(coro, key):
        ctx = Context()
        ctx.run(CURRENT.set, key)
        return loop.create_task(coro, context=ctx)

    async def sibling():
        await stop_side
        return transaction(x, 7, 13)[0]

    def finish(data):
        results.put(transaction(data.x, 3, 7))
        received.set_result(None)

    async def writer(data):
        finish(data)

    def transfer(data):
        scheduled.append(loop.create_task(writer(data)))

    def bridge(data):
        loop.call_later(.008, transfer, data)

    def unrelated(value):
        extra.append(transaction(value, 11, 19))

    async def initial(data):
        # Identical first operation in every case. The observer never sees it.
        results.put(transaction(data.x, 2, 1))
        if mode == 'single':
            received.set_result(None)
        elif mode == 'paused':
            await asyncio.sleep(.270)
            finish(data)
        elif mode == 'child':
            async def continuation(value):
                await asyncio.sleep(.008)
                finish(value)
            scheduled.append(loop.create_task(continuation(Number(data.x))))
        else:
            if mode == 'cache':
                held.append(data)
            if mode == 'background':
                loop.call_later(.300, unrelated, data.x)
            # No registration of a continuation by the application.
            loop.call_later(.008, bridge if mode == 'chain' else transfer,
                            Number(data.x), context=Context() if mode == 'detached' else None)

    def submit():
        value = Number(x)
        if tracked:
            weak = ref(value, lambda _: notices.put((owner, 'released')))
        root = launch(initial(value), owner)
        return root, weak if tracked else None

    try:
        if tracked:
            monitor = pool.submit(observer)
            require(active.wait(5))
        reading = pool.submit(reader)
        require(ready.wait(5))
        neighbor = launch(sibling(), side)
        origin = now()
        root, weak = submit()
        loop.run_until_complete(received)
        writes, check, available, edge, finish_time = reading.result(5)
        if mode == 'cache':
            sleep(.270)
            held.clear()
        if mode == 'background':
            loop.run_until_complete(asyncio.sleep(.315))
        require(root.done() and not neighbor.done())
        root.result()
        for task in scheduled:
            task.result()
        stamps = monitor.result(5) if tracked else {}
        require(not tracked or (weak() is None and all(v == {side} for v in retained.values())))
        stop_side.set_result(None)
        value = loop.run_until_complete(neighbor)
        logic = ([v for v, _, _ in writes], check, value, [v for v, _, _ in extra])
        times = (origin, [w[1:] for w in writes], available, edge, finish_time, stamps,
                 [w[1:] for w in extra])
        return logic, times
    finally:
        loop.close()


def capture(smoke):
    rng = Random(48802)
    docs = []
    with ThreadPoolExecutor(max_workers=2) as pool:
        for i in range(1 if smoke else N):
            design = list(product(MODES, STARTS))
            rng.shuffle(design)
            for mode, start in design:
                x = rng.randrange(1, 1_000_000)
                first = bool((i+MODES.index(mode)+STARTS.index(start)) % 2)
                pair = {v: run(mode, start, x, v, pool) for v in (first, not first)}
                logic = (mode, start, x, first, pair[False][0], pair[True][0])
                times = (pair[False][1], pair[True][1])
                docs.append((logic, times))
    return docs, [digest(r) for r, _ in docs], [digest(t) for _, t in docs]


def score(docs, pins, ticks):
    outcomes, schedule = defaultdict(Counter), defaultdict(Counter)
    periods = defaultdict(list)
    for (record, clock), pin, tick in zip(docs, pins, ticks, strict=True):
        require(digest(record) == pin and digest(clock) == tick)
        mode, start, x, first, base, test = record
        expected = [2*x+1] + ([] if mode == 'single' else [3*x+7])
        require(base == test == (expected, x+1, 7*x+13, [11*x+19] if mode == 'background' else []))
        prefix = mode+'/'+start
        for tracked, (origin, spans, available, edge, finish_time, stamps, extra) in enumerate(clock):
            require(len(spans) == len(expected) and all(0 < origin <= a <= b for a, b in spans))
            lo = max(a for a, _ in spans)
            hi = max(b for _, b in spans)
            require(lo <= hi <= available <= edge <= finish_time)
            require(len(extra) == (mode == 'background') and all(b >= a > hi for a, b in extra))
            require(set(stamps) == (set(RULES) if tracked else set()))
            if not tracked:
                control = hi-origin
                periods[prefix+'/control'].append(control)
        schedule[prefix].update(n=1, writes=len(expected), read=1, retained=1,
                                test_first=int(first), extra=len(extra))
        for name, value in [('instrumented', hi-origin), ('cost', hi-origin-control),
                            ('first_cost', spans[0][1]-origin-(clock[0][1][0][1]-clock[0][0])),
                            ('slack', edge-hi)]:
            periods[prefix+'/'+name].append(value)
        for k, stamp in stamps.items():
            ok = hi <= stamp < lo+LIMIT
            earlier = stamp-origin < clock[0][3]-clock[0][0]
            outcomes[prefix+'/'+k].update(n=1, early=int(stamp < lo), uncertain=int(lo <= stamp < hi),
                    ok=int(ok), late=int(stamp >= lo+LIMIT), before=int(ok and stamp < edge),
                    after=int(ok and stamp >= edge), before_control=int(ok and earlier),
                    paired=int(ok and stamp < edge and earlier))
            periods[prefix+'/'+k].append(stamp-hi)
    def summary(v):
        a = sorted(v)
        return [len(a), a[0], a[(len(a)-1)//2], a[(len(a)*95-1)//100], a[-1]]

    return dict(observed=schedule, retire=outcomes, ns={k: summary(v) for k, v in periods.items()})


def audit(doc, count):
    require(len(doc['observed']) == 16 and len(doc['retire']) == 16*len(RULES))
    require(len(doc['ns']) == 16*(len(RULES)+5))
    for mode, when in product(MODES, STARTS):
        prefix = mode+'/'+when
        row = doc['observed'][prefix]
        require(row['read'] == row['retained'] == row['n'] == count)
        require(row['writes'] == count*(1+(mode != 'single')))
        require(row['extra'] == count*(mode == 'background'))
        if count == N:
            require(row['test_first'] == N//2)
        for name in (*RULES, 'slack', 'cost', 'first_cost', 'control', 'instrumented'):
            key = prefix+'/'+name
            n, *v = doc['ns'][key]
            require(n == count and v == sorted(v))
            if name not in RULES:
                require(name in ('cost', 'first_cost') or v[0] >= 0)
                continue
            t = doc['retire'][key]
            require(min(t.values()) >= 0 and t['n'] == count ==
                    sum(t[j] for j in ('early', 'ok', 'uncertain', 'late')))
            require(t['before']+t['after'] == t['ok'] and t['before_control'] <= t['ok'])
            require(t['before']+t['before_control']-t['ok'] <= t['paired'] <=
                    min(t['before'], t['before_control']))


def load(name):
    return json.loads((HERE/name).read_bytes())


def main():
    require(sys.argv[1:] in (['--audit'], ['--smoke'], ['--verify'], ['--collect']))
    name = 'seal488b.json'
    result = HERE/'results488b.json'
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
        require(seal['observations'] == digest(pins) and seal['blocks'] == len(pins) == N*16)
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
    print('488B inputs, arithmetic and subscriptions match. Clocks and races vary.')


if __name__ == '__main__':
    main()
