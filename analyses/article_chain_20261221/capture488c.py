"""488C. Same in-memory assignments as 488B, high-resolution event-loop clock."""
import asyncio
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextvars import Context
from itertools import permutations, product
import json
from pathlib import Path
from random import Random
import sys
from time import get_clock_info, perf_counter, perf_counter_ns as now, sleep
from types import FunctionType

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture488b as original
from capture488b import MODES, STARTS, RULES, N, LIMIT, digest, commit, require, load

ARMS = ('plain', 'sham', 'tracked')
DELAYS = dict(single=(), paused=(270,), child=(8,), copy=(8,), cache=(8,),
              chain=(8, 8), detached=(8,), background=(300, 8, 315))
NS = 1_000_000_000
TICK = get_clock_info('perf_counter').resolution
SEAL = 'seal488c.json'
RESULT = 'results488c.json'


def noop(*unused):
    pass


class Precise(original.Scheduled):
    def __init__(self, post, sham, timers):
        require(0 < TICK < .008 and not (post and sham))
        super().__init__(post)
        self._clock_resolution = TICK
        self.sham, self.timers = sham, timers
        if sham:
            self.set_task_factory(self._dummy)

    def time(self):
        return perf_counter()

    def _dummy(self, loop, coro, *, context=None):
        task = asyncio.Task(coro, loop=loop, context=context)
        if self._key(context) is not None:
            task.add_done_callback(noop, context=Context())
        return task

    def call_later(self, delay, callback, *args, context=None):
        entered = now()
        when = self.time() + delay
        row = [round(delay*NS), entered, round(when*NS), None]
        self.timers.append(row)

        def timed():
            fired = now()
            require(row[-1] is None)
            row[-1] = fired
            callback(*args)

        def dummy_timer():
            try:
                timed()
            finally:
                noop()

        target = dummy_timer if self.sham and self._key(context) is not None else timed
        # Scheduled.call_at still handles context inheritance and cancellation.
        return self.call_at(when, target, context=context)


def expected(mode, start):
    ms = list(DELAYS[mode])
    if start == 'later':
        ms.append(15)
    if mode == 'cache':
        ms.append(270)
    return [v*1_000_000 for v in ms]


def validate(timers, mode, start):
    # Each row follows scheduling order, not firing order (background).
    require([r[0] for r in timers] == expected(mode, start))
    for delay, entered, deadline, fired in timers:
        require(all(type(v) is int for v in (delay, entered, deadline, fired)))
        require(entered > 0 and deadline >= entered and fired >= deadline)
        require(fired-entered >= delay)
    if mode == 'chain':
        require(timers[1][1] >= timers[0][3])


def run(mode, start, x, arm, pool):
    timers, pauses = [], []

    def timed_sleep(delay):
        entered = now()
        sleep(delay)
        fired = now()
        n = round(delay*NS)
        pauses.append([n, entered, entered+n, fired])

    def create(post):
        require(bool(post) == (arm == 'tracked'))
        return Precise(post, arm == 'sham', timers)

    # Reuse the original function, isolating its two dependencies. No mutation
    # of 488B's globals, the standard asyncio loop or the process-wide clock.
    env = dict(original.run.__globals__, Scheduled=create, sleep=timed_sleep)
    trial = FunctionType(original.run.__code__, env)
    logic, times = trial(mode, start, x, arm == 'tracked', pool)
    timers.extend(pauses)
    validate(timers, mode, start)
    return logic, times, timers


def order(block, mode, start):
    # Adjacent blocks reverse the full order. Each pair is balanced 4:4.
    cell = 2*MODES.index(mode) + STARTS.index(start)
    p = (block//2 + cell) % 3
    seq = ARMS[p:] + ARMS[:p]
    return seq if (block+cell) % 2 == 0 else seq[::-1]


def capture(smoke):
    rng = Random(48802)
    docs, pins, ticks = [], [], []
    with ThreadPoolExecutor(max_workers=2) as pool:
        for i in range(1 if smoke else N):
            design = list(product(MODES, STARTS))
            rng.shuffle(design)
            for mode, start in design:
                x = rng.randrange(1, 1_000_000)
                seq = order(i, mode, start)
                arms = {a: run(mode, start, x, a, pool) for a in seq}
                logic, clocks, timers = zip(*(arms[a] for a in ARMS), strict=True)
                record = (mode, start, x, seq, logic)
                docs.append((record, clocks, timers))
                pins.append(digest(record))
                ticks.append(digest((clocks, timers)))
    return docs, pins, ticks


def summary(values):
    a = sorted(values)
    n = len(a)
    return [n, a[0], a[(n-1)//2], a[(n*95-1)//100], a[-1]]


def score(docs, pins, ticks):
    projected = ([], [])
    groups, waits, costs, signs = defaultdict(Counter), defaultdict(list), defaultdict(list), defaultdict(Counter)
    orders = defaultdict(Counter)
    inputs = []
    for index, ((record, clocks, timers), pin, tick) in enumerate(zip(docs, pins, ticks, strict=True)):
        require(digest(record) == pin and digest((clocks, timers)) == tick)
        mode, start, x, seq, results = record
        block = index//16
        require(seq == order(block, mode, start))
        prefix = mode+'/'+start
        orders[prefix]['/'.join(seq)] += 1
        require(len(results) == len(clocks) == len(timers) == 3)
        for i, arm in enumerate(ARMS):
            validate(timers[i], mode, start)
            origin, spans, available, edge, _, _, _ = clocks[i]
            require(all(entered >= origin for _, entered, _, _ in timers[i]))
            if mode != 'single':
                final = timers[i][1 if mode in ('chain', 'background') else 0]
                require(spans[0][1] <= final[1] and final[3] <= spans[1][0])
            if start == 'later':
                timer = timers[i][len(DELAYS[mode])]
                require(available <= timer[1] <= timer[-1] <= edge)
            for j, (delay, entered, deadline, fired) in enumerate(timers[i]):
                kind = 'timer' if j < len(DELAYS[mode]) else 'sleep'
                key = f'{arm}/{kind}/{delay//1_000_000}'
                waits[key+'/duration'].append(fired-entered)
                waits[key+'/slack'].append(fired-deadline)
        for i in range(2):
            first = seq.index('tracked') < seq.index(ARMS[i])
            pair = (mode, start, x, first, results[i], results[2])
            projected[i].append((pair, (clocks[i], clocks[2])))
        # Reconstruct the frozen 488B sequence including its original order bit.
        first = bool((block+MODES.index(mode)+STARTS.index(start)) % 2)
        inputs.append(digest((mode, start, x, first, results[0], results[2])))
        for i, j in ((2, 0), (2, 1), (1, 0)):
            def elapsed(k):
                return clocks[k][1][-1][1] - clocks[k][0]
            cost = elapsed(i)-elapsed(j)
            key = prefix+'/'+ARMS[i]+'-'+ARMS[j]
            costs[key].append(cost)
            signs[key].update(n=1, negative=int(cost<0), zero=int(cost==0))
        origin, spans, _, edge, _, stamps, _ = clocks[2]
        lo, hi = max(a for a, _ in spans), max(b for _, b in spans)
        before = min(edge-origin, *(r[3]-r[0] for r in clocks[:2]))
        for k, t in stamps.items():
            groups[prefix+'/'+k].update(n=1, strict=int(hi <= t < lo+LIMIT and t-origin < before))
    if len(docs) == N*16:
        require(digest(inputs) == load('seal488b.json')['observations'])
    old = [original.score(rows, [digest(r) for r, _ in rows], [digest(t) for _, t in rows])
           for rows in projected]
    return dict(plain=old[0], sham=old[1], triple=groups, orders=orders, signs=signs,
                cost_ns={k: summary(v) for k,v in costs.items()},
                timer_ns={k: summary(v) for k,v in waits.items()})


def audit(doc, count):
    for arm in ARMS[:2]:
        original.audit(doc[arm], count)
    require(len(doc['orders']) == 16 and len(doc['triple']) == 16*len(RULES))
    require(len(doc['cost_ns']) == len(doc['signs']) == 48)
    for mode, start in product(MODES, STARTS):
        path = mode+'/'+start
        orders = Counter('/'.join(order(i, mode, start)) for i in range(count))
        require(doc['orders'][path] == orders)
        for i, j in permutations(ARMS, 2):
            if count == N:
                require(sum(n for seq,n in orders.items() if seq.index(i)<seq.index(j)) == count//2)
        for arm in ARMS[:2]:
            require(doc[arm]['ns'][path+'/cost'] == doc['cost_ns'][path+'/tracked-'+arm])
        for rule in RULES:
            a, b = [doc[arm]['retire'][path+'/'+rule] for arm in ARMS[:2]]
            require(all(a[k] == b[k] for k in ('n','early','ok','late','uncertain','before','after')))
            r = doc['triple'][path+'/'+rule]
            require(r['n'] == count and max(0, a['paired'] + b['paired'] - a['before']) <=
                    r['strict'] <= min(a['paired'], b['paired']))
    for k, (n, *v) in doc['cost_ns'].items():
        s = doc['signs'][k]
        require(n == s['n'] == count and v == sorted(v))
        require(0 <= s['negative'] <= count-s['zero'] <= count)
    expected_counts = Counter()
    for arm, mode, start in product(ARMS, MODES, STARTS):
        for j, delay in enumerate(expected(mode, start)):
            kind = 'timer' if j < len(DELAYS[mode]) else 'sleep'
            for metric in ('slack', 'duration'):
                expected_counts[f'{arm}/{kind}/{delay//1_000_000}/{metric}'] += count
    require(set(doc['timer_ns']) == set(expected_counts))
    for k, (n, *v) in doc['timer_ns'].items():
        require(n == expected_counts[k] and v == sorted(v))
        require(v[0] >= (int(k.split('/')[2])*1_000_000 if k.endswith('/duration') else 0))


def main():
    require(sys.argv[1:] in (['--audit'], ['--smoke'], ['--collect'], ['--verify']))
    mode = sys.argv[1]
    if mode == '--audit':
        doc = load(RESULT)
        require(doc['seal'] == load(SEAL))
        audit(doc, N)
        return
    create, smoke = mode == '--collect', mode == '--smoke'
    if create:
        require(not (HERE/RESULT).exists() and not (HERE/SEAL).exists())
    docs, pins, ticks = capture(smoke)
    seal = {}
    if not smoke:
        meta = dict(arms=list(ARMS), modes=list(MODES), starts=list(STARTS), rules=list(RULES),
                    n=N, clock=digest(ticks), resolution=TICK, python=sys.version.split()[0])
        seal = commit(pins, meta, SEAL) if create else load(SEAL)
        require(seal['observations'] == digest(pins) and seal['blocks'] == len(docs) == 16*N)
        require(all(meta[k] == seal[k] for k in meta if k != 'clock'))
        require(not create or seal['clock'] == meta['clock'])
    doc = dict(seal=seal, **score(docs, pins, ticks))
    audit(doc, 1 if smoke else N)
    if smoke:
        print('Technical checks passed', len(docs))
        return
    if create:
        with (HERE/RESULT).open('x', encoding='utf8', newline='\n') as f:
            json.dump(doc, f, sort_keys=True, separators=(',', ':'))
            f.write('\n')
    saved = load(RESULT)
    audit(saved, N)
    require(saved['seal'] == seal and saved['orders'] == doc['orders'])
    require(not create or saved == doc)
    print('488C verified assignments, timer lower bounds and paired controls')


if __name__ == '__main__':
    main()
