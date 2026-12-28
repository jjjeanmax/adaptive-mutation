"""Short tasks, same host, same numeric consumer. No sleeping or retries."""
import base64
from collections import Counter
import hashlib
import json
from multiprocessing import get_context
from pathlib import Path
from random import Random
import sys
from time import perf_counter_ns as clock
import zlib

import trial255 as trial
import score255
import phase_party_binding as m
from phase_party_consumer import Consumer


def local(task, buf, observe):
    pair, key, instruction, policy, route, rows, weights = task
    values = (37,) * 5
    sink = {p: [] for p in route}
    created = clock()
    routing = tuple(sink)
    preparation = issue = receipt = 0
    predicted = applied = 63
    if observe:
        payload = key, created, created, instruction, policy, routing, rows, weights
        consumer = Consumer()
        consumer.replace(*trial.register(payload, clock()))
        ticket = consumer.prepare(clock(), teaching=True)
        finished = clock()
        preparation = finished - created
    start = clock()
    if observe:
        a = consumer.issue(ticket, start, clock())
        issue = clock()
        predicted = a.compatible
        receipt = clock()
    compressed = zlib.compress(buf, 1)
    ready = clock()
    if observe:
        check = consumer.consume(ticket, a, start, issue, receipt, clock())
        applied = check.compatible
        state = consumer.current
        rows, weights = state.totals.data, state.weights.data
        routing = state.snapshot.routing.observation.data
    use = clock()
    result = trial.compute(values, rows, weights)
    for p in routing:
        sink[p].append(result)
    end = clock()
    if observe and use >= check.until:
        applied = 63
    return dict(prepare=preparation, issue=issue-start if observe else None,
                receipt=receipt-start if observe else None, ready=ready-start,
                use=use-start, end=end-start, predict=predicted, applied=applied,
                sink=list(sink.items()), bytes=len(compressed))


def exercise_changes(task):
    pair, key, instruction, policy, route, rows, weights = task
    a = Consumer()
    payload = key, 1, 1, instruction, policy, route, rows, weights
    snap, data, inputs = trial.register(payload, 2)
    result = {}
    for i, role in enumerate(m.ROLES):
        a.replace(snap, data, inputs)
        t = a.prepare(5, teaching=True)
        old = a.issue(t, 6, 7)
        if old is m.EMPTY:
            raise RuntimeError('invalid initial observation')
        changed = tuple(1 + int(j == i) for j in range(3))
        new = snap._replace(revisions=changed,
                            **{role: snap[2+i]._replace(revision=2)})
        a.replace(new, data, inputs)
        result[role] = int(a.consume(t, old, 6, 7, 8, 9) is not m.EMPTY)
        a.replace(snap, data, inputs)
        a.prepare(10, teaching=True)
        result[role + '_back'] = int(a.consume(t, old, 6, 7, 8, 11) is not m.EMPTY)
    return result


def collect():
    rng = Random(2551)
    ctx = get_context('spawn')
    client, server = ctx.Pipe()
    child = ctx.Process(target=trial.worker, args=(server,))
    child.start()
    server.close()
    records = []
    try:
        if not client.recv():
            raise RuntimeError('worker start failed')
        buffer = Random(255).randbytes(131072)
        tasks = trial.workload(255)
        order = [(n, j) for n in (4, 128) for j in range(len(tasks))]
        rng.shuffle(order)
        for size, index in order:
            task, buf = tasks[index], buffer[:1024*size]
            modes = ['c1', 'c2', 'pipe', 'local']
            rng.shuffle(modes)
            obs = {}
            for mode in modes:
                if mode == 'pipe':
                    obs[mode] = trial.run(client, task, buf)
                else:
                    obs[mode] = local(task, buf, mode == 'local')
            records.append(dict(index=index, size=size, modes=modes, data=obs,
                                changes=exercise_changes(task)))
    finally:
        client.send(None)
        child.join()
        client.close()
    if child.exitcode != 0:
        raise RuntimeError('worker error')
    return records


def validate(records):
    assert len(records) == 512
    assert len({(r['index'], r['size']) for r in records}) == 512
    original = json.loads(zlib.decompress(base64.b64decode(
        Path('records255.zb64').read_bytes())))
    summary = {}
    for size in (4, 128):
        items = [r for r in records if r['size'] == size]
        assert len(items) == 256
        counts = Counter()
        changes = Counter()
        match = {}
        for record in items:
            old = original[record['index']]
            obs = record['data']
            assert set(obs) == {'c1', 'c2', 'local', 'pipe'}
            peer = obs['pipe']
            for name in ('pair', 'key', 'values', 'weights', 'totals', 'owner',
                         'instruction', 'route'):
                assert old[name] == peer[name]
            expected, *_ = score255.reference(old)
            assert all(d['sink'] == old['sink'] and d['bytes'] == peer['bytes']
                       for d in obs.values())
            changes.update(record['changes'])
            control = min(obs['c1']['use'], obs['c2']['use'])
            for mode in ('local', 'pipe'):
                d = obs[mode]
                correct = d['applied'] == expected
                own = d['receipt'] < d['use'] < min(d['end'], score255.DEADLINE)
                tag = 'regular' if expected == 1 else 'deviation'
                counts[mode + '_error_' + tag] += int(d['applied'] not in (expected, 63))
                counts[mode + '_unknown_' + tag] += int(d['applied'] == 63)
                for label, success in (
                        ('own', correct and own),
                        ('control', correct and own and d['use'] < control),
                        ('inclusive', correct and own and
                         d['use'] + d['prepare'] < min(score255.DEADLINE, control))):
                    name = mode + '_' + label
                    counts[name + '_' + tag] += int(success)
                    match.setdefault((name, old['pair']), []).append(success)
        for (name, _), successes in match.items():
            assert len(successes) == 2
            counts[name + '_pairs'] += int(all(successes))
        def middle(values):
            return sum(sorted(values)[127:129])/2
        times = {mode: {k: middle([r['data'][mode][k] for r in items])
                        for k in ('prepare', 'use', 'end')}
                 for mode in ('c1', 'c2', 'local', 'pipe')}
        summary[size] = dict(scores=counts, stale=changes, median_ns=times)
    return summary


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    path = Path(sys.argv[2])
    if sys.argv[1] == 'measure':
        raw = json.dumps(collect(), separators=(',', ':'), sort_keys=True).encode()
        with path.open('xb') as f:
            f.write(base64.b64encode(zlib.compress(raw, 9)) + b'\n')
        print(hashlib.sha256(raw).hexdigest())
    elif sys.argv[1] == 'score':
        records = json.loads(zlib.decompress(base64.b64decode(path.read_bytes())))
        print(json.dumps(validate(records), sort_keys=True, indent=2))
    else:
        raise SystemExit('measure or score and a path required')
