"""Evaluate the sealed consumer run independently of the observer."""
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median
import base64
import hashlib
import json
import sys
import zlib

DIGEST = '2d99f624c86562848ffd0e8f89087cc16e008093b4fa03e66d72b69ba8c78124'
DEADLINE = 250_000_000


def reference(row):
    # Different calculation: perturb inputs and evaluate the full output.
    def output(x):
        return sum(weight * sum(a*b for a, b in zip(x, vector))
                   for weight, vector in zip(row['weights'], row['totals'] + [[1]*5]))
    x = row['values']
    y = output(x)
    assert len(x) == 5 and y == 555
    changed = []
    for sign in (-1, 1):
        affected = []
        for i in range(len(x)):
            source = x.copy()
            source[i] += sign
            if output(source) != y:
                affected.append(i)
        assert len(affected) == 1
        changed.append(affected[0])
    assert changed[0] == changed[1]
    field = changed[0]
    assert all(s == [y] for _, s in row['sink'])
    parties = {party for party, _ in row['sink']}
    assert parties == set(row['route']) and len(parties) == len(row['sink'])
    failed = [role for role in ('instruction', 'owner')
              if any([field, party] not in row[role] for party in parties)]
    assert len(failed) <= 1
    return (1 if not failed else 8 if field < 2 else 32), parties, failed, field


def scores(data):
    assert len(data) == 256 and len({tuple(r['key']) for r in data}) == 256
    summary = defaultdict(Counter)
    pairs = defaultdict(list)
    by_pair = Counter()
    cells = Counter()
    cell_ok = Counter()
    timelines = ('prepare', 'observed', 'cut', 'issue', 'receipt', 'ready', 'use', 'end')
    for r in data:
        assert 0 < r['observed'] < r['cut'] < r['issue'] < r['receipt']
        assert 0 < r['ready'] < r['use'] < r['end']
        expected, parties, failed, field = reference(r)
        methods = {k: r[k] for k in ('field_rule', 'count_rule', 'predict', 'applied')}
        methods['strict'] = (r['applied'] if r['receipt'] < r['use'] <
                             min(DEADLINE, r['end']) else 63)
        methods.update(r['faults'])
        assert len(methods) == 12
        if r['applied'] != 63:
            assert r['applied'] == r['predict'] and r['receipt'] < r['use']
        for k, answer in methods.items():
            assert answer in (1, 8, 32, 63)
            label = 'correct' if answer == expected else 'unknown' if answer == 63 else 'error'
            summary[k][str(expected) + '_' + label] += 1
        pairs[r['pair']].append((expected, methods, r, parties, failed, field))
    assert len(pairs) == 128
    for both in pairs.values():
        first, second = sorted(both, key=lambda x: x[0])
        assert first[0] == 1 and second[0] in (8, 32) and first[5] == second[5]
        for k in ('instruction', 'owner', 'totals', 'weights', 'bytes', 'values'):
            assert first[2][k] == second[2][k]
        assert len(first[3]) == len(second[3]) and len(first[3] ^ second[3]) == 2
        cell = f'{second[0]}_{len(second[3])}_{second[4][0]}'
        cells[cell] += 1
        for k in first[1]:
            ok = all(verdict == outputs[k] for verdict, outputs, *_ in both)
            by_pair[k] += int(ok)
            if k == 'strict':
                cell_ok[cell] += int(ok)
    assert len(cells) == 8 and set(cells.values()) == {16}
    times = {key: {'median': median(r[key] for r in data),
                   'max': max(r[key] for r in data)} for key in timelines}
    return dict(by_class=summary, both_correct=by_pair, cells=cells, strict=cell_ok,
                times_ns=times, received_before_use=sum(r['receipt'] < r['use'] for r in data),
                applied_before_limit=sum(r['use'] < DEADLINE for r in data))


if __name__ == '__main__':
    if not __debug__:
        raise ValueError('verification requires assertions')
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name('records255.zb64')
    raw = zlib.decompress(base64.b64decode(path.read_bytes().strip(), validate=True))
    if len(sys.argv) == 1 and hashlib.sha256(raw).hexdigest() != DIGEST:
        raise ValueError('sealed run changed')
    print(json.dumps(scores(json.loads(raw)), sort_keys=True, indent=2))
