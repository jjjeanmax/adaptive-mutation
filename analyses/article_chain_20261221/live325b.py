"""One local synthetic series. Worker computation traces are scored separately."""
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import astuple
from hashlib import sha256
import json
from multiprocessing import get_context
from pathlib import Path
import random
import struct
import sys
from time import perf_counter_ns as now, sleep

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from phase_consumer_retirement import Consumer, Ledger, retired, retired_together, silence_deadline


def check(ok):
    if not ok:
        raise ValueError('incomplete 325B series')


def pins():
    paths = (HERE / 'PLAN325B.md', Path(__file__), HERE / 'score325b.py',
             LAB / 'phase_consumer_retirement.py', LAB / 'tests' / 'test_phase_consumer_retirement.py')
    return {f.name: sha256(f.read_bytes().replace(b'\r\n', b'\n')).hexdigest() for f in paths}


def wait_until(target):
    while (delay := target - now()) > 0:
        sleep(delay / 1e9)


def receive(channel):
    check(channel.poll(10))
    return channel.recv()


def compute(material, release, side, part):
    data = material.result(timeout=10)
    if part:
        release.result(timeout=10)
    start = now()
    value = sum((i + 1 + side) ** (part + 1) * x for i, x in enumerate(data))
    return part, start, now(), value


def worker(channel, side, destination):
    traces = []
    with channel, ThreadPoolExecutor(max_workers=1) as pool:
        channel.send('ready')
        while True:
            job = receive(channel)
            if job is None:
                break
            key, extra = job
            material, release = Future(), Future()
            jobs = tuple(pool.submit(compute, material, release, side, k)
                         for k in range(1 + extra))
            sealed = now()
            channel.send('sealed')
            body = receive(channel)
            arrival = now()
            material.set_result(struct.unpack('<512I', body))
            jobs[0].result(timeout=10)
            assigned = tuple(range(len(jobs)))
            channel.send((key, assigned, (0,)))
            check(receive(channel) == 'resume')
            release.set_result(True)
            results = [f.result(timeout=10) for f in jobs]
            channel.send((key, assigned, tuple(k for k, f in enumerate(jobs) if f.done())))
            traces.append([astuple(key), sealed, arrival, sha256(body).hexdigest(), results])
    with destination.open('x', encoding='utf8') as stream:
        json.dump(traces, stream)


def expose(ack, mode, stage):
    key, assigned, finished = ack
    if mode in (3, 4) or (mode == 2 and stage == 0):
        return Ledger(key, True, mode == 4, (0,), (0,))
    return Ledger(key, stage > 0 or mode != 5, True, assigned, finished)


class Observer:
    def __init__(self, keys, mask):
        self.keys = keys
        self.mask = mask
        self.first = [0, 0]
        self.views = [None, None]
        self.signals = [[0, 0, 0] for _ in keys]
        self.history = []

    def accept(self, side, view, stage):
        seen = now()
        if not stage:
            self.first[side] = seen
        self.views[side] = view
        if not self.signals[side][2] and retired(self.keys[side], view):
            self.signals[side][2] = now()
        if all(self.views) and not self.signals[0][1] and retired_together(self.keys, self.views):
            self.signals[0][1] = self.signals[1][1] = now()
        self.history.append([stage, side, seen, astuple(view), now()])

    def timers(self):
        for side, received in enumerate(self.first):
            target = silence_deadline(self.mask, received)
            if target is not None:
                wait_until(target)
                self.signals[side][0] = now()


def series(channels, processes):
    rng = random.Random(32502)
    plan = [(v, mask, left, right, mode) for v in (1, 2) for mask in (25, 32)
            for left in (0, 1) for right in (0, 1) for mode in range(1, 6)]
    rng.shuffle(plan)
    for run, (revision, mask, left, right, mode) in enumerate(plan, 1):
        keys = tuple(Consumer(run, side, revision) for side in range(2))
        observer = Observer(keys, mask)
        dispatch = now()
        for c, key, work in zip(channels, keys, (left, right)):
            c.send((key, work))
        for c in channels:
            check(receive(c) == 'sealed')
        body = struct.pack('<512I', *((run + j) * (revision + j) for j in range(512)))
        sent = now()
        for c in channels:
            c.send(body)
        initial = []
        for side, c in enumerate(channels):
            ack = receive(c)
            initial.append(ack)
            observer.accept(side, expose(ack, mode, 0), 0)
        observer.timers()
        wait_until(max(observer.first) + 265_000_000)
        for side, ack in enumerate(initial):
            observer.accept(side, expose(ack, mode, 1), 1)
        wait_until(max(observer.first) + 320_000_000)
        check(all(p.is_alive() for p in processes))
        resume = now()
        for c in channels:
            c.send('resume')
        for side, c in enumerate(channels):
            observer.accept(side, expose(receive(c), mode, 2), 2)
        check(all(p.is_alive() for p in processes))
        yield [run, revision, mask, left, right, mode, dispatch, sent, resume,
               observer.history, observer.signals, now()]


def main():
    out = HERE / 'records325b.json'
    truth = [HERE / f'outcomes325b_{s}.json' for s in range(2)]
    check(not any(p.exists() for p in (out, *truth)))
    hashes = pins()
    context = get_context('spawn')
    pipes = [context.Pipe() for _ in truth]
    channels = [p[0] for p in pipes]
    workers = [context.Process(target=worker, args=(p[1], side, truth[side]), daemon=True)
               for side, p in enumerate(pipes)]
    for p, pair in zip(workers, pipes):
        p.start()
        pair[1].close()
    try:
        for c in channels:
            check(receive(c) == 'ready')
        rows = list(series(channels, workers))
        for c in channels:
            c.send(None)
        for p in workers:
            p.join(10)
            check(p.exitcode == 0)
    finally:
        for c in channels:
            c.close()
        for p in workers:
            if p.is_alive():
                p.terminate()
                p.join()
    check(hashes == pins())
    with out.open('x', encoding='utf8') as stream:
        json.dump({'pins': hashes, 'pairs': rows}, stream)
    print('325B pairs', len(rows))


if __name__ == '__main__':
    main()
