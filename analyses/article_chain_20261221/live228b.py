"""Two local tasks at a time. An independent process owns cell limits.

The owner sees opaque bindings and policies only. The observer never sees the
study arm, cause, or owner history. The caller collects their logs afterwards.
"""
from base64 import b64encode
from hashlib import sha256
from itertools import product
import json
import multiprocessing as mp
from pathlib import Path
from random import Random
import sys
from time import perf_counter_ns as now
from uuid import uuid4
import zlib

from live225 import TABLE, CAT, PAIRS, Query, Scope, Call, Field, estimate, HERE
from phase_request_cell_limit import Binding, Prior, Limit, Snapshot, observe

FIRST = sum(PAIRS, ())
SECOND = FIRST[2:]
CAP = (4, 8, 16)
MODES = ('clean', 'lost_notice', 'missing', 'neighbor', 'stale')
RAW = bytes(range(256)) * 16


def receive(conn):
    if not conn.poll(20):
        raise TimeoutError('no local response')
    return conn.recv()


def owner(pipe):
    history = []
    pipe.send(True)
    while True:
        job = pipe.recv()
        if job is None:
            pipe.send(history)
            return
        bindings, old, new, fault = job
        # The authoritative event log stays here until the whole batch ends.
        originals = [(b, 1, old) for b in bindings]
        revised = [(b, 2, n) for b, n in zip(bindings, new, strict=True)]
        events = [[now(), originals]]
        pipe.send(originals)
        if pipe.recv() != 'revise':
            raise ValueError('bad update')
        events.append([now(), revised])
        pipe.send([None if fault in ('missing', 'lost_notice')
                   else (a if fault == 'stale' else b)
                   for a, b in zip(originals, revised, strict=True)])
        for _ in range(2):
            token, who = pipe.recv()
            i = bindings.index(who)
            item = revised[i]
            events.append([now(), token, item])
            if fault == 'neighbor':
                item = revised[1-i]
            elif fault == 'missing':
                item = None
            elif fault == 'stale':
                item = originals[i]
            pipe.send((token, item))
        history.append(events)


def fields(binding, spec):
    return tuple(Field(binding.call, binding.edition,
                       tuple(row[k] for row in TABLE), now()) for k in spec)


def group(first, second):
    # Independent use, no branch on a prediction or on the owner policy.
    buckets = {}
    i, j = second
    for ordinal, row in enumerate(TABLE):
        part = (first[ordinal], row[i], row[j])
        buckets[part] = buckets.get(part, 0) | 1 << ordinal
    return sorted(buckets.values())


def control(first, second):
    start = now()
    size = len(zlib.compress(RAW))
    use = now()
    result = group(first, second)
    return [start, use, now(), size, result]


def preliminary(b, history, inputs, value, start, request, receipt):
    # The message is the direct reply to this round on a dedicated pipe.
    # An absent second reply means the comparison retains its previous value.
    if value is None:
        return None
    token = b.call.query.request + str(request)
    at = now()
    ans = observe(b, history, CAT, inputs, Snapshot(token, Limit(*value, receipt)),
                  start=start, requested=request, at=at, nonce=token, classroom=True)
    return [at, now(), ans]


def measure(pipe, b, history, inputs, start, notice, spec, before):
    saved = history.rows
    ctrl = control(saved, spec) if before else None
    token = uuid4().hex
    requested = now()
    pipe.send((token, b))
    size = len(zlib.compress(RAW))
    received_token, value = receive(pipe)
    received = now()
    snapshot = (None if value is None else
                Snapshot(received_token, Limit(*value, received)))
    at = now()
    result = observe(b, history, CAT, inputs, snapshot, start=start,
                     requested=requested, at=at, nonce=token,
                     notice=notice, classroom=True)
    delivered = now()
    use = now()
    actual = group(saved, spec)
    end = now()
    if ctrl is None:
        ctrl = control(saved, spec)
    # Diagnostic variants run outside the measured path.
    real = observe(b, history, CAT, inputs, snapshot, start=start,
                   requested=requested, at=at, nonce=token, notice=notice)
    base = estimate(b.call, CAT, inputs, start=start, at=at, classroom=True)
    return [token, requested, received_token, value, received, at, delivered,
            use, end, size, actual, result, real, base, ctrl]


def run(pipe, job, before):
    f, s, old, new, flip, mode = job
    first, second = FIRST[f], SECOND[s]
    if flip:
        first, second = first[::-1], second[::-1]
    session = uuid4().hex
    binds = [Binding(Call(Scope(session, str(i), 1),
                          Query(uuid4().hex, 'table', 2, 'GET'), 0),
                     'table1', 'analyst', 'sink') for i in range(2)]
    caps = (CAP[new], CAP[(new+1) % 3])
    start = now()
    histories, current = [], []
    for b in binds:
        prior = tuple(2 * row[first[0]] + row[first[1]] for row in TABLE)
        history = Prior(b, prior, now())
        inputs = fields(b, second)
        histories.append(history)
        current.append(inputs)
    request = now()
    pipe.send((binds, CAP[old], caps, mode))
    old_values = receive(pipe)
    admitted = now()
    provisional = [preliminary(b, histories[i], current[i], old_values[i],
                               start, request, admitted) for i, b in enumerate(binds)]
    update = now()
    pipe.send('revise')
    notification = receive(pipe)
    noticed = now()
    rows = []
    for i in range(2):
        payload = notification[i]
        notice = None if payload is None else Limit(*payload, noticed)
        cached = preliminary(binds[i], histories[i], current[i], payload, start, update, noticed)
        sample = measure(pipe, binds[i], histories[i], current[i], start,
                         notice, second, before)
        rows.append([histories[i], current[i], provisional[i], payload, cached, sample])
    return [job, before, start, request, old_values, admitted, update, noticed, rows]


def capture():
    ctx = mp.get_context('spawn')
    parent, child = ctx.Pipe()
    worker = ctx.Process(target=owner, args=(child,))
    worker.start()
    child.close()
    try:
        if receive(parent) is not True:
            raise RuntimeError('owner did not start')
        jobs = list(product(range(6), range(4), range(3), range(3), range(2), MODES))
        schedule = [(job, cause) for job in jobs for cause in (0, 1)]
        rng = Random(228)
        rng.shuffle(schedule)
        records, causes = [], []
        for j, (job, cause) in enumerate(schedule):
            records.append(run(parent, job, bool(j % 2)))
            causes.append(cause)
        parent.send(None)
        ledger = receive(parent)
        return dict(records=records, causes=causes, ledger=ledger)
    finally:
        parent.close()
        worker.join(5)
        if worker.is_alive():
            worker.terminate()
            worker.join()


if __name__ == '__main__':
    if len(sys.argv) != 2 or Path(sys.argv[1]).exists():
        raise SystemExit('supply unused destination for the record')
    doc = capture()
    inputs = [Path(__file__), HERE/'PLAN228B.md', HERE/'live225.py',
              *[HERE.parents[1]/'experiments/article2-attack-state-lab-v02'/name
                for name in ('phase_request_cell_limit.py', 'phase_request_joint_view.py',
                             'phase_request_history.py','phase_request_tasks.py')]]
    doc['pins'] = {p.name:sha256(p.read_bytes()).hexdigest() for p in inputs}
    blob = b64encode(zlib.compress(json.dumps(doc, separators=(',', ':')).encode(), 9))
    with Path(sys.argv[1]).open('xb') as f:
        for i in range(0, len(blob), 120):
            f.write(blob[i:i+120] + b'\n')
    print(len(doc['records']), len(doc['ledger']), len(blob))
