"""An isolated numeric exercise. The worker never sees pair labels or sink logs."""
from itertools import product
from multiprocessing import get_context
from pathlib import Path
from random import Random
from time import perf_counter_ns as clock
import base64
import hashlib
import json
import sys
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[2] /
                       'experiments/article2-attack-state-lab-v02'))
import phase_party_binding as m


def document(key, start, created, received, data):
    return m.info.Observation(key, created, received, start + m.info.MAX_AGE, data)


def register(payload, received):
    key, start, created, task, owner, routing, rows, program = payload
    def doc(data):
        return document(key, start, created, received, data)
    snap = m.Snapshot(key, (1, 1, 1), *(
        m.Witness(role, 1, True, doc(values))
        for role, values in zip(m.ROLES, (task, owner, routing))))
    return snap, doc(rows), doc(program)


def faults(s, field, start, cut, report, emitted, received, now):
    ins, owner, route = s[2:]
    key = s.key
    def score(p):
        return m.assess(p, field, start, cut, teaching=True).compatible
    changes = {
        'lost': score(s._replace(owner=None)),
        'late': score(s._replace(owner=owner._replace(
            observation=owner.observation._replace(received=cut)))),
        'wrong_task': score(s._replace(instruction=ins._replace(
            observation=ins.observation._replace(key=(key[0], key[1]+1, *key[2:]))))),
        'partial': score(s._replace(routing=route._replace(
            complete=False, observation=route.observation._replace(
                data=route.observation.data[:1])))),
    }
    # Wrong routing receipt and its duplicate agree, but an independent
    # consumer snapshot can still reject the changed observation at use.
    shared = tuple(sorted(set(owner.observation.data) & set(ins.observation.data)))
    corrected = tuple(x for x in shared if x[0] == field)
    wrong = s._replace(routing=route._replace(
        observation=route.observation._replace(data=corrected)))
    fake = m.assess(wrong, field, start, cut, teaching=True)
    for name, old, fresh, a in (
            ('revised', s, s._replace(revisions=(1, 2, 1)), report),
            ('one_wrong', wrong, s, fake), ('both_wrong', wrong, wrong, fake)):
        changes[name] = m.at_use(a, old, fresh, field, start, cut,
                                 emitted, received, now, teaching=True).compatible
    return changes


def worker(conn):
    conn.send(True)
    while True:
        payload = conn.recv()
        if payload is None:
            return
        seen = clock()
        snap, rows, program = register(payload, seen)
        start = payload[1]
        cut = clock()
        spec = m.bind_numeric(snap, rows, program, start, cut)
        answer = m.assess(*spec, start, cut, teaching=True) if spec else m.EMPTY
        conn.send((seen, cut, answer, clock()))


def workload(seed):
    rng = Random(seed)
    tasks = []
    for pair, (kind, n, narrow, repeat) in enumerate(product(
            (0, 1), (1, 2), ('instruction', 'owner'), range(16))):
        ids = rng.sample(range(100, 9900), n+1)
        rng.shuffle(ids)
        one, two = rng.randrange(2), rng.randrange(2, 5)
        rows = tuple(tuple(4+4*(k == i)+(k == j) for k in range(5))
                     for i, j in ((one, two), (two, one)))
        weights = ((4, -1, -12), (-1, 4, -12))[kind]
        # Both policies list all parties, some only for the other field.
        def rule(role):
            return tuple(sorted((f, p) for f in (one, two) for p in ids
                                if role != narrow or f != (one, two)[kind]
                                or p != ids[-1]))
        for side in (0, 1):
            route = list(ids[side:side+n])
            rng.shuffle(route)
            key = tuple(rng.sample(range(1, 2**30), 7))
            tasks.append((pair, key, rule('instruction'), rule('owner'),
                          tuple(route), rows, weights))
    rng.shuffle(tasks)
    return tasks


def compute(inputs, rows, weights):
    a, b = [sum(x*y for x, y in zip(inputs, row)) for row in rows]
    return a*weights[0] + b*weights[1] + sum(inputs)*weights[2]


def run(conn, task, buf):
    pair, key, instruction, policy, route, rows, weights = task
    values = (37,) * 5
    sink = {p: [] for p in route}
    created = clock()
    routing = tuple(sink)
    start = clock()
    payload = (key, start, created, instruction, policy, routing, rows, weights)
    conn.send(payload)
    # A fixed, data-independent local job runs concurrently with the estimate.
    size = len(zlib.compress(buf, 1))
    ready = clock()
    response = None
    checked = m.EMPTY
    accepted = False
    if conn.poll(0):
        response = conn.recv()
        received = clock()
        seen, cut, answer, emitted = response
        # The consumer re-reads the actual keys of the pending accumulators.
        prior = register(payload, seen)
        live = register((key, start, created, instruction, policy, tuple(sink),
                         rows, weights), seen)
        spec = m.bind_numeric(*prior, start, cut)
        current = m.bind_numeric(*live, start, cut)
        if spec and current and spec[1] == current[1]:
            checked = m.at_use(answer, spec[0], current[0], spec[1], start, cut,
                               emitted, received, clock(), teaching=True)
            accepted = checked != m.EMPTY
    use = clock()
    result = compute(values, rows, weights)
    for accumulator in sink.values():
        accumulator.append(result)
    end = clock()
    if response is None:
        response = conn.recv()  # collect a missed result only after application
        received = clock()
    seen, cut, answer, emitted = response
    prior = register(payload, seen)
    spec = m.bind_numeric(*prior, start, cut)
    actual = (checked.compatible if accepted and use < checked.until else m.info.ALL)
    # Separate diagnostic replays. For comparing version faults use ordered
    # logical offsets inside the validity interval, never their latency.
    sim = {}
    if spec and cut+3 < start+m.info.MAX_AGE:
        sim = faults(*spec, start, cut, answer, cut+1, cut+2, cut+3)
    allowed_fields = tuple(sorted({i for i, _ in instruction}))
    owner = prior[1]._replace(data=allowed_fields)
    old = m.info.estimate(key, start, cut, prior[1], prior[2], owner, teaching=True)
    count_only = m.info.ALL
    if spec:
        field = spec[1]
        limit = min(sum(i == field for i, _ in rule) for rule in (instruction, policy))
        count_only = 1 if len(routing) <= limit else (8 if field < 2 else 32)
    return dict(pair=pair, key=key, instruction=instruction, owner=policy,
                route=routing, totals=rows, weights=weights, values=values,
                sink=list(sink.items()), bytes=size, field_rule=old.compatible,
                count_rule=count_only, predict=answer.compatible, applied=actual,
                faults=sim, observed=seen-start, cut=cut-start, issue=emitted-start,
                receipt=received-start, ready=ready-start, use=use-start,
                end=end-start, prepare=start-created)


def main():
    directory = Path(sys.argv[1])
    ctx = get_context('spawn')
    client, server = ctx.Pipe()
    child = ctx.Process(target=worker, args=(server,))
    child.start()
    server.close()
    records = []
    try:
        if not client.recv():
            raise RuntimeError('worker start failed')
        buf = Random(255).randbytes(131072)
        for task in workload(255):
            records.append(run(client, task, buf))
    finally:
        client.send(None)
        child.join()
        client.close()
    if child.exitcode != 0:
        raise RuntimeError('worker failed')
    raw = json.dumps(records, sort_keys=True, separators=(',', ':')).encode()
    with directory.open('xb') as f:
        f.write(base64.b64encode(zlib.compress(raw, 9))+b'\n')
    print(len(records), hashlib.sha256(raw).hexdigest())


if __name__ == '__main__':
    main()
