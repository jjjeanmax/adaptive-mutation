"""Only local arithmetic. Compare four projections on one consumer write."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sys
from threading import current_thread, Event
from time import perf_counter_ns as now, sleep

from live231b import HERE, LAB, Task
from phase_request_nested_exit232b import NestedExits
from phase_request_consumer232c import LocalConsumer, message


def pins():
    paths = (HERE / 'PLAN232C.md', Path(__file__), HERE / 'live231b.py',
             LAB / 'phase_request_nested_exit232b.py', LAB / 'phase_request_consumer232c.py',
             LAB / 'phase_task_completion.py', LAB / 'phase_request_history.py')
    return {p.name: sha256(p.read_bytes().replace(b'\r\n', b'\n')).hexdigest() for p in paths}


def worker(consumer, handle, task, ready, release, log):
    begin = now()
    count, value = 1, sum(range(1, 257))
    consumer.enter(handle, task)
    registered = now()
    ready.set()
    while not release.wait(0.001):
        if now() - begin > 10_000_000_000:
            raise TimeoutError('no release')
        value += sum(range(1, 257))
        count += 1
    consumer.leave(handle)
    final = now()
    value += sum(range(1, 257))
    log.extend([current_thread(), begin, registered, final, count + 1, value, now()])
    return value


def parent(pool, queue, allow, payload):
    child = pool.submit(worker, *payload)
    queue.put(child)
    if not allow.wait(5):
        raise TimeoutError('registration missing')
    return sum(range(1, 257))


def pair(pool, number, mode, first):
    tasks = [Task('num', str(number), str(i+1), 'same', 'mono', 'sum') for i in range(2)]
    live = LocalConsumer()
    monitor = NestedExits()
    handles = [object(), object()]
    release = [Event(), Event()]
    logs, finished = [[], []], [[], []]
    jobs, reports, base = [], [], []
    allow = Event()
    try:
        for i, task in enumerate(tasks):
            ready, allow = Event(), Event()
            queue = SimpleQueue()
            args = live, handles[i], task, ready, release[i], logs[i]
            top = pool.submit(parent, pool, queue, allow, args)
            child = queue.get(timeout=5)
            if not ready.wait(5):
                raise TimeoutError('worker start')
            # This independent callback records the return only for later audit.
            child.add_done_callback(lambda _, k=i: finished[k].append(now()))
            jobs.append((top, child))
            if mode == 3:
                monitor.register(task, (top,), certified_size=2, subscribed=(True,))
            else:
                monitor.register(task, (top, child), certified_size=2, subscribed=(True, False))
            allow.set()
            signal = monitor.receive(timeout=5)
            if signal is None or signal.task != task or monitor.deliver(signal) is not None:
                raise RuntimeError('missing or inconsistent parent notice')
            report = monitor.review(task, 8)
            reports.append(message(task, report))
            base.append([signal.at, report.checked_ns, report.status, report.remaining])

        links = [None, None] if mode == 1 else handles[::-1] if mode == 2 else handles
        old = [live.snapshot(link) for link in links]
        snap = now()
        release[first].set()
        sleep(0.010)

        def apply_both():
            return [live.apply(*inputs) for inputs in zip(tasks, reports, links, old, strict=True)]

        middle = apply_both()
        release_other = now()
        release[1-first].set()
        sleep(0.010)
        retry = apply_both()
        # Read logs and results after the last write.
        work = []
        for i, (top, child) in enumerate(jobs):
            total = child.result(timeout=5)
            work.append([*logs[i][1:], *finished[i], total, top.result(timeout=5)])
        if logs[0][0] is logs[1][0]:
            raise RuntimeError('no simultaneous workers')
        return dict(plan=[mode, first], base=base, snap=snap, middle=middle,
                    release=release_other, retry=retry, work=work, totals=live.totals())
    finally:
        allow.set()
        for event in release:
            event.set()


def collect():
    sources = pins()
    schedule = list(product(range(4), range(2))) * 8
    Random(2323).shuffle(schedule)
    with ThreadPoolExecutor(max_workers=4) as pool:
        rows = [pair(pool, n, *plan) for n, plan in enumerate(schedule)]
    if sources != pins():
        raise RuntimeError('source changed')
    return dict(pins=sources, rows=rows)


if __name__ == '__main__':
    if len(sys.argv) != 2 or Path(sys.argv[1]).exists():
        raise SystemExit('specify one new output file')
    body = json.dumps(collect(), sort_keys=True, separators=(',', ':')) + '\n'
    with Path(sys.argv[1]).open('x', encoding='utf-8', newline='\n') as f:
        f.write(body)
