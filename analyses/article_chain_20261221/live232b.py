"""Two generations of a numerical task and its children beside a long job."""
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

from live231b import HERE, LAB, RuntimeExits, Task, worker
from phase_request_nested_exit232b import NestedExits


def pins():
    paths = (HERE / 'PLAN232B.md', Path(__file__), HERE / 'live231b.py',
             LAB / 'phase_request_nested_exit232b.py', LAB / 'phase_request_runtime_exit231b.py',
             LAB / 'phase_task_completion.py', LAB / 'phase_request_history.py')
    return {p.name: sha256(p.read_bytes().replace(b'\r\n', b'\n')).hexdigest() for p in paths}


def parent(pool, queue, allow, ready, stop, fail, logs):
    start = now()
    value = sum(range(1, 257))
    nested = pool.submit(worker, ready, stop, fail, logs[1])
    queue.put(nested)
    if not allow.wait(10):
        raise TimeoutError('no scheduler registration')
    logs[0].extend((current_thread(), start, value, now()))
    return value


def receipt(observer, jobs):
    signal = observer.receive(timeout=1)
    if signal is None:
        return None, []
    note = observer.deliver(signal)
    return signal, [jobs.index(signal.task), 0 if hasattr(signal, 'observed_ns') else signal.index,
                    signal.observed_ns if hasattr(signal, 'observed_ns') else signal.at,
                    now(), note.available_ns if note else None]


def review(monitor, task):
    check = monitor.review(task, 8)
    return [check.status, check.remaining, check.checked_ns]


def outcome(job, log, names):
    try:
        answer = job.result(timeout=5)
    except ArithmeticError:
        answer = -1
    thread, *details = log
    return [names.setdefault(thread, len(names)), *details, answer, now()]


def run(pool, session, plan, names):
    mode, one, two = plan
    tasks = [Task('num', str(session), str(version), 'main', 'mono', 'sum') for version in (1, 2)]
    other = tasks[0]._replace(scope='neighbor')
    tasks.append(other)
    reference = RuntimeExits(capacity=3)
    nested = NestedExits()
    ready, stop, log = Event(), Event(), []
    neighbor = pool.submit(worker, ready, stop, False, log)
    all_stops = [stop]
    try:
        if not ready.wait(5):
            raise TimeoutError('neighbor')
        nested.register(other, (neighbor,), certified_size=1, subscribed=(True,))
        stages = []
        prior = None
        for position, fail in enumerate((one, two)):
            task = tasks[position]
            release, started, finish = Event(), Event(), Event()
            all_stops.extend((release, finish))
            queue = SimpleQueue()
            logs = [[], []]
            top = pool.submit(parent, pool, queue, release, started, finish, fail, logs)
            child = queue.get(timeout=5)
            if not started.wait(5):
                raise TimeoutError('child')
            reference.register(task, top)
            jobs = (top,) if mode == 3 else (top, child)
            nested.register(task, jobs, certified_size=2,
                            subscribed=(True,) if mode == 3 else (True, mode == 0))
            bound = now()
            duplicate = nested.deliver(prior) if position else None
            before = review(nested, task)
            release.set()
            _, base = receipt(reference, tasks)
            prior, first = receipt(nested, tasks)
            base_check = review(reference, task)
            active = review(nested, task)
            sibling = review(nested, other)
            sent = now()
            finish.set()
            terminal = []
            if mode == 0:
                _, terminal = receipt(nested, tasks)
            else:
                # The timer runs independently of the worker journal and outcome.
                while True:
                    sleep(0.010)
                    note = nested.refresh(task) if mode in (1, 3) else None
                    if note:
                        terminal = [position, 1, note.source_ns, now(), note.available_ns]
                        break
                    if now() - sent >= 260_000_000:
                        break
            final = review(nested, task)
            neighbor_check = review(nested, other)
            stages.append(dict(bound=bound, duplicate=int(duplicate is not None), before=before,
                               base=base, first=first, base_check=base_check, active=active,
                               sibling=sibling, sent=sent, terminal=terminal, final=final,
                               neighbor=neighbor_check, parent=outcome(top, logs[0], names),
                               child=outcome(child, logs[1], names)))
        released = now()
        stop.set()
        _, arrival = receipt(nested, tasks)
        check = review(nested, other)
        return dict(plan=plan, stages=stages, released=released, arrival=arrival,
                    check=check, worker=outcome(neighbor, log, names))
    finally:
        for event in all_stops:
            event.set()


def collect():
    sources = pins()
    schedule = list(product(range(4), range(2), range(2))) * 4
    Random(232).shuffle(schedule)
    names = {}
    with ThreadPoolExecutor(max_workers=3) as pool:
        rows = [run(pool, i, plan, names) for i, plan in enumerate(schedule)]
    if sources != pins():
        raise RuntimeError('source changed')
    return dict(pins=sources, rows=rows)


if __name__ == '__main__':
    if len(sys.argv) != 2 or Path(sys.argv[1]).exists():
        raise SystemExit('specify one new output file')
    doc = collect()
    body = json.dumps(doc, sort_keys=True, separators=(',', ':'))
    with Path(sys.argv[1]).open('x', encoding='utf-8', newline='\n') as f:
        f.write(body + '\n')
