"""Equal readings on one local clock. No distributed time assumptions."""
from collections import Counter
import base64
import hashlib
import json
from pathlib import Path
from random import Random
import sys
from time import perf_counter_ns as clock
import zlib

import trial255 as trial
import short255 as short
from phase_party_consumer import Consumer, LocalSequence
from score255 import reference, DEADLINE


def observe(task, buf, cls):
    pair, key, instruction, policy, route, rows, weights = task
    values = (37,) * 5
    sink = {p: [] for p in route}
    created = clock()
    payload = key, created, created, instruction, policy, tuple(sink), rows, weights
    consumer = cls()
    consumer.replace(*trial.register(payload, clock()))
    ticket = consumer.prepare(clock(), teaching=True)
    finished = clock()
    start = clock()
    check = clock()
    a = consumer.issue(ticket, start, check)
    issue = clock()
    predicted = a.compatible
    receipt = clock()
    compressed = zlib.compress(buf, 1)
    ready = clock()
    final = consumer.consume(ticket, a, start, issue, receipt, clock())
    applied = final.compatible
    state = consumer.current
    rows, weights = state.totals.data, state.weights.data
    routing = state.snapshot.routing.observation.data
    use = clock()
    result = trial.compute(values, rows, weights)
    for p in routing:
        sink[p].append(result)
    end = clock()
    if use >= final.until:
        applied = 63
    return dict(prepared=ticket is not None, prepare=finished-created,
                check=check-start, issue=issue-start, receipt=receipt-start,
                ready=ready-start, use=use-start, end=end-start,
                predict=predicted, applied=applied, sink=list(sink.items()),
                bytes=len(compressed))


def measure():
    rng = Random(2552)
    tasks = trial.workload(255)
    buffer = Random(255).randbytes(131072)
    records = []
    order = [(n, j) for n in (4, 128) for j in range(len(tasks))]
    rng.shuffle(order)
    for size, index in order:
        task, buf = tasks[index], buffer[:size*1024]
        modes = ['c1', 'c2', 'strict', 'sequence']
        rng.shuffle(modes)
        obs = {}
        for mode in modes:
            if mode.startswith('c'):
                obs[mode] = short.local(task, buf, False)
            else:
                obs[mode] = observe(task, buf, Consumer if mode == 'strict' else LocalSequence)
        records.append(dict(index=index, size=size, modes=modes, data=obs))
    return records


def score(records):
    assert len(records) == 512
    assert {(r['index'], r['size']) for r in records} == {
        (i, n) for i in range(256) for n in (4, 128)}
    original = json.loads(zlib.decompress(base64.b64decode(
        Path('records255.zb64').read_bytes())))
    summary = {}
    for size in (4, 128):
        items = [r for r in records if r['size'] == size]
        for mode in ('strict', 'sequence'):
            counts = Counter()
            pairs = {}
            for row in items:
                old = original[row['index']]
                data = row['data']
                truth, *_ = reference(old)
                d = data[mode]
                assert all(x['sink'] == old['sink'] and x['bytes'] == d['bytes']
                           for x in data.values())
                assert 0 <= d['check'] <= d['issue'] <= d['receipt'] < d['use'] < d['end']
                control = min(data['c1']['use'], data['c2']['use'])
                counts['prepared'] += d['prepared']
                counts['check_equal_start'] += d['check'] == 0
                counts['issue_equal_receipt'] += d['issue'] == d['receipt']
                counts['ties'] += d['check'] == 0 or d['issue'] == d['receipt']
                counts['forecast_correct'] += d['predict'] == truth
                counts['unknown'] += d['applied'] == 63
                counts['error'] += d['applied'] not in (truth, 63)
                counts['miss_at_tie'] += (d['applied'] == 63 and
                                         (d['check'] == 0 or d['issue'] == d['receipt']))
                ok = d['applied'] == truth and d['use'] < DEADLINE
                for name, good in (('local', ok), ('control', ok and d['use'] < control),
                                   ('inclusive', ok and d['use'] + d['prepare'] <
                                    min(control, DEADLINE))):
                    counts[name] += good
                    pairs.setdefault((name, old['pair']), []).append(good)
            for (name, _), v in pairs.items():
                assert len(v) == 2
                counts[name + '_pairs'] += all(v)
            summary[f'{mode}_{size}'] = counts
    return summary


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    path = Path(sys.argv[2])
    if sys.argv[1] == 'measure':
        raw = json.dumps(measure(), separators=(',', ':'), sort_keys=True).encode()
        with path.open('xb') as f:
            f.write(base64.b64encode(zlib.compress(raw, 9)) + b'\n')
        print(hashlib.sha256(raw).hexdigest())
    elif sys.argv[1] == 'score':
        records = json.loads(zlib.decompress(base64.b64decode(path.read_bytes())))
        print(json.dumps(score(records), sort_keys=True, indent=2))
    else:
        raise SystemExit('measure or score and a path required')
