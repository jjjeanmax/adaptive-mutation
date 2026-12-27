"""Local numerical trial. Keep worker reference logs out of the observer."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
import sys
from threading import current_thread, Event
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from phase_task_completion import CompletionObserver, Task
from phase_request_runtime_exit231b import RuntimeExits


def pins():
    paths = (HERE / 'PLAN231B.md', Path(__file__), LAB / 'phase_request_runtime_exit231b.py',
             LAB / 'phase_task_completion.py', LAB / 'phase_request_history.py')
    return {p.name: sha256(p.read_bytes().replace(b'\r\n', b'\n')).hexdigest() for p in paths}


def worker(ready, finish, early, audit):
    started = now()
    count, value = 1, sum(range(1, 257))
    ready.set()
    while not finish.wait(0.001):
        if now() - started > 60_000_000_000:
            raise TimeoutError('no local release')
        value += sum(range(1, 257))
        count += 1
    # Also demonstrate work after the release on intentionally failed jobs.
    boundary = now()
    value += sum(range(1, 257))
    count += 1
    if not early:
        value += sum(range(1, 257))
        count += 1
    audit.extend((current_thread(), started, count, value, boundary, now()))
    if early:
        raise ArithmeticError('controlled failure')
    return value


def measure(pool, number, plan, thread_names):
    first, fail, again, delayed = plan
    # One named operation on each of two resources, with version renewal.
    tasks = [Task('numeric', str(number), '1', str(i), 'mono', 'sum') for i in range(2)]
    tasks.append(tasks[first]._replace(version='2'))
    early = [0, 0, again]
    early[first] = fail
    neighbor = 1 - first
    baseline = [CompletionObserver(task) for task in tasks]
    runtime = RuntimeExits(capacity=3)
    done, audit, jobs = [Event() for _ in tasks], [[] for _ in tasks], [None] * 3

    def start(i):
        ready = Event()
        jobs[i] = pool.submit(worker, ready, done[i], early[i], audit[i])
        runtime.register(tasks[i], jobs[i])
        if not ready.wait(10):
            raise TimeoutError('worker start')
        return now()

    def release(i):
        at = now()
        done[i].set()
        return at

    def checks(indices):
        result = []
        for i in indices:
            old = baseline[i].review(tasks[i], 8, now())
            new = runtime.review(tasks[i], 8)
            result.append([i, old.status, old.remaining, old.checked_ns,
                           new.status, new.remaining, new.checked_ns])
        return result

    def receive():
        signal = runtime.receive(timeout=1)
        pulled = now()
        if signal is None:
            return None, []
        note = runtime.deliver(signal)
        receipt = [tasks.index(signal.task), signal.observed_ns, pulled,
                   note.available_ns if note else None]
        return signal, receipt

    try:
        # Submit both tasks before waiting for either to complete.
        start(0)
        bound = start(1)
        released = release(first)
        if delayed:
            renewal = start(2)
        signal, receipt = receive()
        initial = checks((first, neighbor))
        if not delayed:
            renewal = start(2)
        duplicate = runtime.deliver(signal)
        replay = now()
        overlap = checks((2, neighbor, first))
        stages = []
        for i in (2, neighbor):
            sent = release(i)
            _, trace = receive()
            stages.append([sent, trace, checks((i, first, neighbor if i == 2 else 2))])
        end = now()
        # The independent worker journal and outcome become accessible here.
        workers = []
        for i, job in enumerate(jobs):
            try:
                outcome = job.result(timeout=10)
            except ArithmeticError:
                outcome = -1
            joined = now()
            thread, *log = audit[i]
            name = thread_names.setdefault(thread, len(thread_names))
            workers.append([name, *log, outcome, joined])
        return dict(plan=plan, workers=workers, bound=bound, released=released,
                    renewal=renewal, receipt=receipt, initial=initial, replay=replay,
                    duplicate=int(duplicate is not None), overlap=overlap,
                    stages=stages, end=end)
    finally:
        for event in done:
            event.set()


def collect():
    sources = pins()
    schedule = list(product(range(2), repeat=4)) * 4
    Random(231).shuffle(schedule)
    names = {}
    with ThreadPoolExecutor(max_workers=2) as pool:
        rows = [measure(pool, n, plan, names) for n, plan in enumerate(schedule)]
    if sources != pins():
        raise RuntimeError('changed sources')
    return dict(pins=sources, rows=rows)


if __name__ == '__main__':
    if len(sys.argv) != 2 or Path(sys.argv[1]).exists():
        raise SystemExit('specify one new output file')
    doc = collect()
    with Path(sys.argv[1]).open('x', encoding='utf-8', newline='\n') as f:
        f.write(json.dumps(doc, sort_keys=True, separators=(',', ':')) + '\n')
