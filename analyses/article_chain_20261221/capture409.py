"""Paired, nonblocking local scheduling. Only hashes and summaries persist."""
from concurrent.futures import ThreadPoolExecutor
from itertools import permutations, product, combinations
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
sys.path[:0] = [str(HERE), str(LAB)]
import win409 as win
from phase_receipt409 import Lease, PRIORS, bounds, identify, inspect
from channel368 import commit, digest
from calibration369 import require, verify_or_write

ARMS = ('control', 'early', 'concurrent', 'bound')
BLOCKS = 20


def trial(pool, setup, ordered, lease, epoch, k, arm):
    src, refs, _, dest, reader = setup
    win.clear(dest)
    inbox = SimpleQueue()
    at = now()
    if arm == 'early':
        forecast = inspect(refs, ordered, k, win.same)
        inbox.put(forecast)
    if arm == 'bound':
        forecast = lease.predict(epoch, ordered, k)
        inbox.put(forecast)
    future = pool.submit(win.worker, src, ordered, inbox)
    if arm == 'concurrent':
        forecast = inspect(refs, ordered, k, win.same)
        inbox.put(forecast)
    if arm == 'control':
        forecast = None
    got, received, read = future.result()
    require((received is None and got is None) or
            (got == forecast and at <= received < read))
    return forecast, got, None if received is None else received-at, read-at, win.receive(reader)


def degraded(refs, ordered, k):
    flags = identify(refs, ordered, win.same)
    require(flags is not None)
    tests = {}
    for n in (1, 2, 4):
        tests[str(n)] = [
            bounds(tuple(None if j in missing else x for j, x in enumerate(flags)), k)
            for missing in combinations(range(4), n)]
    tests['prior'] = [bounds(flags, None)]
    tests['numbers'] = [inspect(refs, ordered, k, lambda a, b: a == b)]
    return tests


def run_block(pool, rng, smoke):
    words = tuple(rng.sample(range(1, 2**60), 4))
    schedule = list(product(permutations(range(4)), PRIORS, (False, True)))
    rng.shuffle(schedule)
    if smoke:
        schedule = [((3, 0, 1, 2), 1, False)]
    with win.block(rng, words) as setup:
        _, refs, handles, _, _ = setup
        epoch = object()
        require(not set(refs).intersection(handles))
        started = now()
        lease = Lease(epoch, refs, handles, win.same)
        setup_ns = now()-started
        rows = []
        try:
            for indices, k, hidden in schedule:
                ordered = tuple(handles[i] for i in indices)
                order = rng.sample(ARMS, 4)
                runs = {a: trial(pool, setup, ordered, lease, epoch, k, a) for a in order}
                degraded_views = degraded(refs, ordered, k)
                rows.append((indices, k, hidden, order, runs, degraded_views))
        finally:
            lease.close()
    return words, setup_ns, rows


def main(smoke):
    rng = Random(409)
    with ThreadPoolExecutor(max_workers=1) as pool:
        pool.submit(now).result()
        data = [run_block(pool, rng, smoke) for _ in range(1 if smoke else BLOCKS)]
    if smoke:
        words, _, rows = data[0]
        for a, record in rows[0][4].items():
            require(record[-1] == (words[1], words[2]))
            if a != 'control':
                require(record[0] == 8)
        print('ABI and synthetic reception OK')
        return
    signatures = list(map(digest, data))
    summary = dict(jobs=sum(len(r[2]) for r in data), arms=list(ARMS),
                   executions=4*sum(len(r[2]) for r in data))
    require(summary['jobs'] == 4800)
    # The sealed digest includes the assignments, order, actual received bytes,
    # missing fields, results, predictions and per-job intervals.
    commit(signatures, dict(summary=summary), 'seal409.json')
    from score409 import score
    result = score(data)
    require(signatures == list(map(digest, data)))
    verify_or_write('results409.json', dict(summary=summary, **result))
    print('Scored', result['matched'])


if __name__ == '__main__':
    main('--smoke' in sys.argv)
