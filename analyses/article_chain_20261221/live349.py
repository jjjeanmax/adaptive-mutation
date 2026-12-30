"""Two local clients with local consumers and a separate numerical worker."""
import json
from multiprocessing import get_context
from multiprocessing.connection import wait
from pathlib import Path
from random import Random
from struct import pack, unpack
import sys
from threading import Barrier, Thread
from time import perf_counter_ns as now
import zlib

HERE = Path(__file__).resolve().parent
ROOT = Path('G:/dissertation/Lab02/series349')
PRED, USED = ROOT/'client.z', ROOT/'worker.z'
LAB = HERE.parents[1]/'experiments/article2-attack-state-lab-v02'
sys.path[:0] = [str(HERE), str(LAB)]
import phase_request_automaton as engine

MODES = ('control', 'base', 'compiled', 'missing', 'partial')
SEED = 'lab02-349-queue-1'


def verify(ok):
    if not ok:
        raise ValueError('inconsistent observation, plan, or clock')


def pins():
    import live347
    verify(ROOT.resolve(strict=True).drive.upper() == 'G:')
    return dict(prior=live347.pins(), changes={f.name:live347.H(f.read_bytes()) for f in (
        HERE/'PLAN349.md', HERE/'live349.py', HERE/'judge349.py',
        Path(engine.__file__), LAB/'phase_request_marginal.py', LAB/'phase_request_pooled.py')})


def scenarios():
    import trial341m
    batches = trial341m.scenario(SEED, 'plan')
    groups = [tuple(x[0] for x in group) for key, group in batches if key.startswith('nine/')]
    verify(len(groups) == 216)
    for group in groups[:16]:
        verify(len(group) == 2 and {q for line in group for _,_,q in line} == set(range(6)))
        yield group


def inputs():
    import capture344
    train = list(capture344.c.c.training())
    verify(len(train) == 672 and sum(map(len,train)) == 167974)
    return train[:144], train[144:]


def cases():
    rng = Random(9349546)
    for i, group in enumerate(scenarios()):
        modes = list(MODES)
        rng.shuffle(modes)
        for mode in modes:
            yield i, mode, group


def data(i, k):
    return tuple(((i+1)*193 + j*7 + k*11) % 1021 for j in range(128))


def packet(i, j, op, numbers):
    return pack('<IIB128H', i, j, ord(op), *numbers)


def worker(pipes, report):
    # No phase, forecast or plan timing is passed to the worker. The
    # simulated service status is available to the client only upon return.
    while True:
        job = report.recv()
        if job is None:
            return
        i, tasks = job
        waiting = {pipe: k for k, pipe in enumerate(pipes)}
        records = [[], []]
        expected = [data(i, k) for k in range(2)]
        report.send(True)
        while waiting:
            for pipe in wait(waiting):
                k = waiting[pipe]
                msg = pipe.recv_bytes()
                arrived = now()
                j = len(records[k])
                op, status = tasks[k][j]
                verify(msg == packet(i, j, op, expected[k]))
                checked = now()
                first = now()
                xs = unpack('<128H', msg[9:])
                total = sum(v*x for v, x in enumerate(xs, 1))
                done = now()
                pipe.send((i, j, status, total))
                records[k].append((j, arrived, checked, first, done, total, status))
                if j+1 == len(tasks[k]):
                    del waiting[pipe]
        report.send(records)


def exercise(model, ports, control, i, mode, requests):
    model.base._lookup.cache_clear()
    outputs = [[], []]
    sync = Barrier(3)
    control.send((i, requests))
    verify(control.recv() is True)

    def send(k):
        port = ports[k]
        seen = outputs[k]
        numbers = data(i, k)
        serial = (model.base if mode == 'base' else model).stream()
        sync.wait(timeout=10)
        for j, op in enumerate(ops[k]):
            begin = now()
            msg = packet(i, j, op, numbers)
            port.send_bytes(msg)
            sent = now()
            if mode != 'control':
                lost = mode in ('missing', 'partial') and j % 16 < 4
                visible = None if mode == 'partial' and lost else op
                mask = serial.issue('GET' if op in 'GDCRX' else 'POST', visible)
                ready = now()
                seen.append([j, begin, sent, ready, mask])
                stored = now()
            else:
                stored = 0
                seen.append([j, begin, sent, 0, 0])
            group, seq, code, total = port.recv()
            received = now()
            verify((group, seq) == (i, j))
            if mode != 'control':
                serial.finish(None if lost else code)
            seen[-1].extend([stored, received, code, total, now()])

    ops = [[op for op, _ in line] for line in requests]
    children = [Thread(target=send, args=(k,), daemon=True) for k in range(2)]
    for thread in children:
        thread.start()
    sync.wait(timeout=10)
    for thread in children:
        thread.join(timeout=30)
        verify(not thread.is_alive())
    verify([len(row) for row in outputs] == list(map(len, requests)))
    verify(control.poll(10))
    return outputs, control.recv()


def run():
    from hashlib import sha256
    freeze = pins()
    verify(not PRED.exists() and not USED.exists())
    a, b = inputs()
    start = now()
    model = engine.Compiled(a, b)
    setup = dict(states=len(model.step), build_ns=now()-start)
    ctx = get_context('spawn')
    p0, c0 = ctx.Pipe()
    p1, c1 = ctx.Pipe()
    p2, c2 = ctx.Pipe()
    executor = ctx.Process(target=worker, args=((c0, c1), c2), daemon=True)
    executor.start()
    clients, usage = [], []
    try:
        for i, mode, group in cases():
            jobs = [[(op, status) for op, status, q in line] for line in group]
            results, records = exercise(model, (p0,p1), p2, i, mode, jobs)
            clients.append([i, mode, results])
            usage.append([i, mode, records])
        p2.send(None)
        executor.join(timeout=10)
        verify(executor.exitcode == 0)
    finally:
        if executor.is_alive():
            executor.terminate()
            executor.join()
    verify(pins() == freeze and len(clients) == 80)
    info = {}
    for path, rows in ((PRED, clients), (USED, usage)):
        blob = zlib.compress(json.dumps(dict(pins=freeze, rows=rows, setup=setup),
                                       separators=(',', ':'), sort_keys=True).encode())
        with path.open('xb') as f:
            f.write(blob)
        info[path.name] = sha256(blob).hexdigest()
    print(json.dumps(dict(files=info, setup=setup)))


if __name__ == '__main__':
    verify(sys.argv[1:] == ['--collect-once'])
    run()
