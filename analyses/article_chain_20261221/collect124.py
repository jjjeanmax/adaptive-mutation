"""Two local numerical workers and a separate process with observation-only inputs."""
from itertools import product
from multiprocessing import get_context
from multiprocessing.connection import wait
from pathlib import Path
from random import SystemRandom
from secrets import token_hex
from time import perf_counter_ns as clock
import json
import sys

LAB = Path(__file__).resolve().parents[2] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from phase_invocation import Invocation
from phase_use import Observation, estimate, current


def run_table(table, w, repeats, shared, q, key, stream):
    start = clock()
    counters = [0] * 16

    def extract(columns):
        values = {}
        for j in columns:
            values[j] = tuple(row[j] for row in table)
            counters[j] += 1
        return values

    projection = (15,) if w == 1 else tuple(range(w))
    batches = [extract(projection) for _ in range(repeats)]
    if q:
        extra = range(4 if q == 3 else 16)
        if shared and all(j in batches[0] for j in extra):
            batches.append({j: batches[0][j] for j in extra})
        else:
            batches.append(extract(extra))
    cut = clock()
    stream.send(Observation(key, tuple(counters), cut, True))
    results = [sum(i * (v + 1)**2 for col in batch.values()
                   for i, v in enumerate(col, 1)) for batch in batches]
    end = clock()
    return key, start, end, results


def worker(control, stream, gate):
    tables = {n: tuple(bytes((17*i + 31*j + 7) % 251 for j in range(16))
                       for i in range(n)) for n in (4, 256)}
    while (job := control.recv()) is not None:
        n, w, repeats, shared, tasks = job
        for key, q in tasks:
            gate.wait(timeout=20)
            control.send(run_table(tables[n], w, repeats, shared, q, key, stream))


def observer(control, streams):
    while (enrollment := control.recv()) is not None:
        w, repeats, keys = enrollment
        indices = {stream: 0 for stream in streams}
        result = []
        while len(result) < 4:
            ready = wait(streams, timeout=20)
            if not ready:
                raise TimeoutError('no observation')
            for stream in ready:
                event = stream.recv()
                received = clock()
                slot = streams.index(stream)
                owner = keys[slot][indices[stream]]
                indices[stream] += 1
                views = estimate(owner, w, repeats, event, received)
                # Materialize both answers before timestamping. The only
                # remaining operation is rejecting expiry at this boundary.
                decision = clock()
                views = current(views, event.cut, decision)
                result.append((owner, event.reads, event.cut, received, decision, views))
        control.send(result)


def receive(channel):
    if not channel.poll(30):
        raise TimeoutError('worker did not return')
    return channel.recv()


def collect(path):
    ctx = get_context('spawn')
    gate = ctx.Barrier(2)
    a, b, monitor = controls = [ctx.Pipe() for _ in range(3)]
    channels = [ctx.Pipe(duplex=False) for _ in (a, b)]
    procs = [ctx.Process(target=worker, args=(c[1], s[1], gate))
             for c, s in zip((a, b), channels)]
    procs.append(ctx.Process(target=observer, args=(monitor[1], [s[0] for s in channels])))
    cases = list(product((4, 256), (1, 4, 16), (1, 2), (0, 1), *[(0, 3, 5)]*4))
    SystemRandom().shuffle(cases)
    with path.open('x', encoding='utf-8', newline='\n') as dest:
        try:
            for p in procs:
                p.start()
            base = clock()
            for n, w, r, shared, *roles in cases:
                sid = token_hex(8)
                keys = [[Invocation(sid, task, k, token_hex(8)) for k in (1, 2)]
                        for task in 'ab']
                monitor[0].send((w, r, keys))
                assignments = {}
                for i, ctl in enumerate((a, b)):
                    tasks = list(zip(keys[i], roles[2*i:2*i+2]))
                    assignments.update(tasks)
                    ctl[0].send((n, w, r, shared, tasks))
                # All decisions are fixed before the coordinator opens either
                # private result channel. No prediction feedback to workers.
                answers = receive(monitor[0])
                truth = {}
                for ctl in (a, b):
                    for _ in range(2):
                        key, start, end, out = receive(ctl[0])
                        truth[key] = (start, end, out)
                for key, reads, cut, recv, decision, views in answers:
                    start, end, out = truth.pop(key)
                    row = dict(id=key, n=n, w=w, r=r, shared=shared, q=assignments[key],
                               reads=reads, out=out, t=[x-base for x in
                               (start, cut, recv, decision, end)], **views._asdict())
                    dest.write(json.dumps(row, separators=(',', ':')) + '\n')
            for ctl in controls:
                ctl[0].send(None)
            for p in procs:
                p.join(15)
                if p.exitcode != 0:
                    raise RuntimeError('child process did not finish normally')
        finally:
            for p in procs:
                if p.is_alive():
                    p.terminate()
                    p.join()
            for pair in controls + channels:
                for conn in pair:
                    conn.close()


if __name__ == '__main__':
    collect(Path(sys.argv[1]))
