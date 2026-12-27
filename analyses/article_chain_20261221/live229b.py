"""Two local numerical workers per session. Both omit the final application notice.

The separate audit stream is read only after both phase reviews. It records
a pre-exit lower bound and an independent OS join upper bound, not a phase.
"""
from hashlib import sha256
import json
import multiprocessing as mp
from pathlib import Path
from random import Random
import sys
from threading import Thread
from time import perf_counter_ns as now


HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from phase_task_completion import CompletionObserver, Task
from phase_task_exit import DedicatedExits


MASK = 8
STATUS = {'unknown': 0, 'completed': 1, 'unavailable': 2, 'unbound': 3}


def pins():
    paths = (HERE / 'PLAN229B.md', Path(__file__), LAB / 'phase_task_exit.py',
             LAB / 'phase_task_completion.py', LAB / 'phase_request_history.py')
    return {path.name: sha256(path.read_bytes()).hexdigest() for path in paths}


def compute():
    return sum(range(1, 257))


def worker(ready, finish, early, audit):
    started = now()
    count, value = 1, compute()
    ready.set()
    while not finish.wait(0.001):
        if now() - started > 60_000_000_000:
            raise TimeoutError('no local release')
        value += compute()
        count += 1
    final_start = 0
    if not early:
        final_start = now()
        value += compute()
        count += 1
    audit.send((started, count, value, final_start, now()))
    audit.close()
    if early:
        raise SystemExit(7)


def witness(proc, joined, lane):
    proc.join()
    joined[lane] = now(), proc.exitcode


def measure(number, first, early):
    ctx = mp.get_context('spawn')
    actors = range(2)
    tasks = tuple(Task('numeric', str(number), str(i+1), 'local', 'mono', 'sum')
                  for i in actors)
    ready = [ctx.Event() for _ in actors]
    finish = [ctx.Event() for _ in actors]
    streams = [ctx.Pipe(duplex=False) for _ in actors]
    procs = [ctx.Process(target=worker, args=(ready[i], finish[i],
                                             i == first and early, streams[i][1]))
             for i in actors]
    joined = [None, None]
    threads = []
    opened = []
    try:
        for i, proc in enumerate(procs):
            proc.start()
            opened.append(proc)
            streams[i][1].close()
        if not all(signal.wait(20) for signal in ready):
            raise TimeoutError('local worker startup')
        baseline = [CompletionObserver(task) for task in tasks]
        receiver = DedicatedExits(zip(tasks, procs))
        for i, proc in enumerate(procs):
            thread = Thread(target=witness, args=(proc, joined, i))
            thread.start()
            threads.append(thread)
        bound = now()
        stages = []
        for lane in (first, 1-first):
            release = now()
            finish[lane].set()
            notices = receiver.collect(timeout=10)
            collected = now()
            received = [[tasks.index(x.task), x.source_ns, x.available_ns] for x in notices]
            checks = []
            for task, observer in zip(tasks, baseline):
                before = observer.review(task, MASK, now())
                after = receiver.review(task, MASK)
                checks.append([STATUS[before.status], before.remaining, before.checked_ns,
                               STATUS[after.status], after.remaining, after.checked_ns])
            stages.append(dict(lane=lane, release=release, received=received,
                               collected=collected, checks=checks, done=now()))
        for thread in threads:
            thread.join(20)
            if thread.is_alive():
                raise TimeoutError('local worker join')
        workers = [[*streams[i][0].recv(), *joined[i]] for i in actors]
        return dict(first=first, early=early, bound=bound, stages=stages, workers=workers)
    finally:
        for signal in finish:
            signal.set()
        for thread in threads:
            thread.join()
        for proc in opened:
            proc.join()
            proc.close()
        for pair in streams:
            for stream in pair:
                stream.close()


def capture():
    start = pins()
    schedule = [(i, j) for _ in range(16) for i in range(2) for j in range(2)]
    Random(229).shuffle(schedule)
    rows = []
    for number, (i, j) in enumerate(schedule):
        rows.append(measure(number, i, j))
        if (number+1)%8 == 0:
            print(number+1, flush=True)
    if pins() != start:
        raise RuntimeError('source changed during measurement')
    return dict(pins=start, rows=rows)


if __name__ == '__main__':
    if len(sys.argv) != 2 or Path(sys.argv[1]).exists():
        raise SystemExit('specify one new JSON output')
    data = capture()
    with Path(sys.argv[1]).open('x', encoding='utf-8', newline='\n') as stream:
        stream.write(json.dumps(data, sort_keys=True, separators=(',', ':'))+'\n')
