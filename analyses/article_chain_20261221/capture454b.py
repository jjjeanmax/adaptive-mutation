"""One local worker, queued and live continuations, synthetic numbers only."""
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from queue import SimpleQueue
from random import Random
import json
import sys
import threading
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path[:0] = [str(HERE), str(LAB)]
from phase_lifecycle454 import Ledger

CASES = ('closed', 'paused', 'queued', 'running', 'cancelled', 'generation')
MODES = ('full', 'drop_close', 'drop_child')
METHODS = ('timer', 'thread', 'parent', 'running', 'ledger', 'refresh')
WINDOW = 250_000_000
WAIT = 5_000_000


def check(ok):
    if not ok:
        raise ValueError('inconsistent fixture or result')


def wait(gate):
    check(gate.wait(5))


def consume(g, records, owner, worker, stamp):
    """No Future, scenario, oracle times or result contents below this boundary."""
    replies = {}
    for mode in MODES:
        view = Ledger(g)
        parent = False
        for event in records:
            gen, _, kind, ticket = event
            if (mode == 'drop_close' and kind == 'close' or
                    mode == 'drop_child' and ticket == 1 and kind == 'admit'):
                continue
            if gen == g and kind == 'close' and ticket == 0:
                parent = True
            view.apply(event)
        flags = {}
        for name, value in (
                ('timer', lambda: now() - stamp >= WAIT),
                ('thread', lambda: not worker.is_alive()),
                ('parent', lambda: parent),
                ('running', lambda: view.valid and bool(view.seen) and not view.running),
                ('ledger', view.release),
                ('refresh', lambda: view.release(owner.view()))):
            answer = value()
            flags[name] = (answer, now())
        replies[mode] = flags
    return replies


def trial(pool, g, case, previous):
    launch, release, root_sent, child_sent, entered, child_started, busy = (
        threading.Event() for _ in range(7))
    owner = Ledger(g)
    q = SimpleQueue()
    futures, lo, hi, worker, trace = {}, {}, {}, [], []
    cell = (19,)
    reads = []

    def notify(kind, ticket):
        event = g, owner.serial, kind, ticket
        check(owner.apply(event))
        q.put(event)

    def done(ticket):
        # The independent Future transition precedes its dispatcher notice.
        def callback(f):
            hi[ticket] = now()
            check(f.done())
            notify('close', ticket)
            (child_sent if ticket else root_sent).set()
        return callback

    def other():
        busy.set()
        wait(release)
        return 7

    def continuation():
        notify('begin', 1)
        child_started.set()
        wait(release)
        out = sum(range(3))
        lo[1] = now()
        return out

    def primary():
        wait(launch)
        worker.append(threading.current_thread())
        notify('begin', 0)
        v = cell[0]
        reads.append(now())
        if case in ('running', 'queued', 'cancelled'):
            if case != 'running':
                futures[2] = pool.submit(other)
            # Same single worker cannot take this job until primary returns.
            child = futures[1] = pool.submit(continuation)
            notify('admit', 1)
            child.add_done_callback(done(1))
        entered.set()
        if case in ('paused', 'generation'):
            wait(release)
        lo[0] = now()
        return v

    def observe():
        # Gates keep a stable state throughout one observation.
        while not q.empty():
            trace.append(q.get_nowait())
        return consume(g, trace, owner, worker[0], reads[0])

    def truth():
        return tuple((futures[i].done(), futures[i].running(), futures[i].cancelled())
                     for i in sorted(futures) if i < 2)

    root = futures[0] = pool.submit(primary)
    notify('admit', 0)
    root.add_done_callback(done(0))
    launch.set()
    try:
        wait(entered)
        if case not in ('paused', 'generation'):
            wait(root_sent)
        if case == 'generation':
            q.put(previous)
        if case == 'running':
            wait(child_started)
        if case in ('queued', 'cancelled'):
            wait(busy)
            check(futures[2].running())
        if case == 'cancelled':
            lo[1] = now()
            check(futures[1].cancel())
            wait(child_sent)
        while now() - reads[0] < WAIT:
            release.wait(max(0, (reads[0] + WAIT - now()) / 1e9))
        initial = truth()
        first = observe()
        check(initial == truth() and worker[0].is_alive())
    finally:
        release.set()
    wait(root_sent)
    if 1 in futures:
        wait(child_sent)
        if case != 'cancelled':
            check(futures[1].result(timeout=5) == 3)
    if 2 in futures:
        check(futures[2].result(timeout=5) == 7)
    check(root.result(timeout=5) == 19)
    final = truth()
    second = observe()
    check(final == truth() and all(row[0] for row in final))
    low, high = max(lo.values()), max(hi.values())
    check(low <= high and len(reads) == 1 and trace[-1][0] == g)
    closed = all(row[0] for row in initial)
    check(closed == (case in ('closed', 'cancelled')))
    if case == 'queued':
        check(initial[0][0] and initial[1] == (False, False, False))
    if case == 'running':
        check(initial[0][0] and initial[1][1])
    if case == 'cancelled':
        check(initial[1][2])
    if case in ('paused', 'generation'):
        check(initial[0][1])
    return worker[0], trace[-1], (case, initial, final, trace, first, second, low, high)


def capture(blocks):
    rng = Random(454)
    out = []
    with ThreadPoolExecutor(max_workers=1) as pool:
        # Prepare a real previous-generation terminal event even if the
        # first randomly selected case starts with a stale notification.
        worker, previous, _ = trial(pool, 1, 'closed', None)
        for block in range(blocks):
            order = list(CASES)
            rng.shuffle(order)
            for case in order:
                current, previous, result = trial(pool, len(out) + 2, case, previous)
                check(current is worker)
                out.append(result)
    return out


def footprint(row):
    case, first, final, trace, a, b, _, _ = row
    flags = [[reply[m][k][0] for m in MODES for k in METHODS] for reply in (a, b)]
    return [case, first, final, trace, flags]


def score(rows):
    by = {}
    lags = defaultdict(list)
    for case, initial, _, _, first, second, low, high in rows:
        closed = all(row[0] for row in initial)
        for mode in MODES:
            for name in METHODS:
                a, t = first[mode][name]
                b, u = second[mode][name]
                check(u >= high and u >= t and (t >= high if closed else t < low))
                early = a and not closed
                at = t if a else u if b else None
                timely = at is not None and high <= at < low + WINDOW
                if at is not None and at >= high:
                    lags[mode, name].append(at - low)
                for key in ('all', case):
                    dst = by.setdefault(key, {}).setdefault(mode, {}).setdefault(
                        name, dict(n=0, closed=0, initial=0, early=0, final=0, timely=0, late=0, absent=0))
                    dst['n'] += 1
                    dst['closed'] += closed
                    dst['initial'] += a
                    dst['early'] += early
                    dst['final'] += b
                    dst['timely'] += timely
                    dst['late'] += at is not None and at >= low + WINDOW
                    dst['absent'] += at is None
    clocks = {mode:{} for mode in MODES}
    for (mode, name), values in lags.items():
        v = sorted(values)
        clocks[mode][name] = [len(v), v[0], v[(len(v)-1)//2], v[-1]]
    return dict(by=by, delay_ns=clocks)


def verify(data, blocks):
    by = data['by']
    check(set(by) == {'all', *CASES})
    for mode in MODES:
        for name in METHODS:
            total = by['all'][mode][name]
            for field, n in total.items():
                check(n == sum(by[c][mode][name][field] for c in CASES))
            for c in by:
                row = by[c][mode][name]
                check(row['n'] == (blocks if c != 'all' else blocks*len(CASES)))
                check(all(type(x) is int and 0 <= x <= row['n'] for x in row.values()))
                check(row['early'] <= min(row['initial'], row['n'] - row['closed']))
                check(row['n'] == sum(row[k] for k in ('early', 'timely', 'late', 'absent')))
            count = total['timely'] + total['late']
            lag = data['delay_ns'][mode].get(name)
            if count:
                check(lag[0] == count and 0 <= lag[1] <= lag[2] <= lag[3])
                check((lag[-1] >= WINDOW) == bool(total['late']))
            else:
                check(lag is None)


def main():
    check(sys.argv[1:] in (['--collect'], ['--verify'], ['--smoke']))
    mode = sys.argv[1]
    blocks = 1 if mode == '--smoke' else 24
    path = HERE / 'results454b.json'
    if mode == '--collect':
        check(not path.exists())
    rows = capture(blocks)
    if mode == '--smoke':
        data = score(rows)
        verify(data, blocks)
        print(data['by']['all']['full'])
        return
    from capture451 import commit, seal_digest, load
    pins = [seal_digest(footprint(r)) for r in rows]
    info = dict(cycles=blocks, jobs=len(rows), clock=seal_digest(rows))
    seal = (commit(pins, info, 'seal454b.json') if mode == '--collect'
            else load('seal454b.json'))
    check(seal['blocks'] == seal['jobs'] == len(rows) and seal['cycles'] == blocks)
    check(seal['observations'] == seal_digest(pins))
    if mode == '--collect':
        check(seal['clock'] == info['clock'])
    data = score(rows)
    verify(data, blocks)
    if mode == '--collect':
        with path.open('x', encoding='utf8', newline='\n') as f:
            json.dump(dict(seal=seal, **data), f, sort_keys=True, indent=1)
            f.write('\n')
    old = load(path.name)
    check(old['seal'] == seal)
    verify(old, blocks)
    for group in data['by']:
        for m in MODES:
            for k, new in data['by'][group][m].items():
                saved = old['by'][group][m][k]
                check(all(new[f] == saved[f] for f in new if f not in ('timely', 'late')))
    print({m:[data['by']['all'][m][k]['timely'] for k in METHODS] for m in MODES})


if __name__ == '__main__':
    main()
