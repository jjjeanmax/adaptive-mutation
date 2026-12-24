"""Rebuild r05 TEST eligibility, features and numeric predictions without fitting.

The independent path only shares the passive channel simulators. Reuse the
original collection afterwards as a comparator, never as prediction input.
"""
from bisect import bisect_left, bisect_right
from collections import Counter
from hashlib import sha256
import json
import math
from pathlib import Path
import random
import sys

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fit121 as f
from ownership108 import runs, ARCHIVES
from verify114 import server

PIN = 'f50873ad8c7322440fc8fffbfa04ff7f95c89431bff7a5d4d98264e8161b7596'
MS = 1_000_000
WIDTHS = {'server': 92, 'paired': 142}


def check(ok, text):
    if not ok:
        raise ValueError(text)


def response(s):
    check(type(s) is int and 100 <= s <= 599, 'status')
    if s in (401, 403):
        return 1
    if 200 <= s < 300:
        return 0
    return 2 if s == 404 else 3


def symbol(e):
    if e['source'] == 'flow':
        return 10
    if e['source'] == 'auth':
        return 8 if e['success'] else 9
    check(e['source'] == 'http', 'source')
    base = {'GET': 0, 'POST': 4}.get(e['method'])
    return 11 if base is None else base + response(e['status'])


def prefix(parts, tick, missing):
    """Check the wire snapshot against original prefixes, including strict ties."""
    at = tick * 50 * MS
    stop = at - 10 * MS
    packet = f.snapshot(parts, at, missing)
    expected = []
    for lane, lost in zip(parts, missing, strict=True):
        count = bisect_left(lane, [stop, -1])
        expected.append(None if lost else dict(count=count, tail=lane[:count][-4:]))
    check(packet == dict(parts=expected, until=stop), 'snapshot mismatch')
    return [None if p is None else p['tail'] for p in packet['parts']]


def client(tail, rows, at):
    # A match is one-sided in event time, conditional on receipt before the cut.
    recent = [(stamp, response(code)) for stamp, code in tail if stamp >= at-1200*MS]
    recent.reverse()
    fields = []
    gaps = [(a[0]-b[0])//MS for a, b in zip(recent, recent[1:])]
    for (stamp, category), gap in zip(recent, [-1]+gaps):
        hits = Counter(k for when, k in rows if stamp-10*MS <= when <= stamp)
        fields.extend([(at-stamp)//MS, category, gap, hits[category], hits[category+4]])
    return ([len(recent), sum(s == 0 for _, s in recent), sum(s == 1 for _, s in recent),
             sum(d < 20 for d in gaps), sum(25 <= d <= 200 for d in gaps)]
            + fields + [-1]*(20-len(fields)))


def rebuild(history, tails, at):
    """History consists exclusively of service observations already delivered."""
    if any(v is None for v in tails):
        return None
    rows = sorted((s, k) for s, k in history if s >= at-1200*MS)
    if not rows or rows[-1][0] < at-200*MS:
        return None
    ages = {k: (at-s)//MS for s, k in rows}
    out = [ages.get(k, -1) for k in range(12)]
    for ms in (50, 100, 200, 500, 1200):
        part = [(s, k) for s, k in rows if s >= at-ms*MS]
        counts = Counter(k for _, k in part)
        out.extend(counts[k] for k in range(12))
        diffs = [(v-u, a != b) for (u, a), (v, b) in zip(part, part[1:])]
        out.extend([len(part), int(bool(part))+sum(d > 20*MS for d, _ in diffs),
                    sum(d <= 20*MS and change for d, change in diffs),
                    sum(d <= 3*MS for d, _ in diffs)])
    for lane in sorted(client(tail, rows, at) for tail in tails):
        out.extend(lane)
    check(len(out) == 142, 'columns')
    return out


def design(records):
    features, indices, counts = [], [], {}
    omitted = Counter()
    for j, (mode, speed) in enumerate((('single', 1.), ('single', 1.5),
                                       ('bursts', 1.), ('bursts', 1.5))):
        drop, jitter, aux = [random.Random(1210200 + 10*j + k) for k in range(3)]
        start = len(features)
        for i, record in enumerate(records):
            events = [dict(e, occurred_s=speed*e['occurred_s'], received_s=speed*e['received_s'])
                      for e in record['events']]
            batches, _ = server(events, mode, drop, jitter)
            check(len(batches) == 477, 'grid')
            slots = {}
            for c in sorted(record['clients'], key=lambda x: x['time_s']):
                slots.setdefault(c['actor'], []).append([round(c['time_s']*speed*1e9), c['status']])
            check(1 <= len(slots) <= 2, 'client lanes')
            lanes = list(slots.values()) + [[]]*(2-len(slots))
            history = []
            for tick, batch in enumerate(batches, 4):
                tails = prefix(lanes, tick, [aux.random() < .1, aux.random() < .1])
                lo = 0 if tick == 4 else (tick-1)/20
                for e in batch:
                    check(lo <= e['received_s'] < tick/20 and
                          0 <= e['occurred_s'] <= e['received_s'], 'service prefix')
                    history.append((round(e['occurred_s']*1e9), symbol(e)))
                if tick == 480:
                    continue
                row = rebuild(history, tails, tick*50*MS)
                if row is None:
                    omitted['missing' if None in tails else 'stale'] += 1
                    continue
                features.append(row)
                indices.append((i, speed, tick))
        counts[mode+str(j % 2)] = len(features)-start
    check(len(features)+omitted.total() == 36*4*476, 'coverage')
    return np.asarray(features, dtype=np.int32), indices, counts, omitted


def leaf_values(tree, x):
    """Evaluate every row in parallel by recursively partitioning row numbers."""
    out = np.empty(len(x))

    def visit(i, rows):
        col, threshold, left, right, value = tree[i]
        if col == -1:
            check(left == right == 0 and math.isfinite(value), 'leaf')
            out[rows] = value
            return
        check(0 <= col < x.shape[1] and i < left < len(tree) and
              i < right < len(tree) and math.isfinite(threshold), 'split')
        higher = x[rows, col] > threshold
        visit(left, rows[~higher])
        visit(right, rows[higher])

    visit(0, np.arange(len(x)))
    return out


def predict(model, x):
    temp = model['temperature']
    check(.05 <= temp <= 20 and model['threshold'] == .8 and
          model['columns'] == x.shape[1] and len(model['trees']) == 480, 'model')
    scores = np.tile(np.asarray(model['base'], dtype=np.float64), (len(x), 1))
    for q in range(6):
        for tree in model['trees'][q::6]:
            scores[:, q] += leaf_values(tree, x)
    scores /= temp
    values = np.exp(scores - scores.max(axis=1, keepdims=True))
    p = values / values.sum(axis=1, keepdims=True)
    check(np.isfinite(p).all(), 'probability')
    return p


def labels(records, indices):
    out = []
    for index, speed, tick in indices:
        truth = records[index]['truth']
        times = [speed*r['time_s'] for r in truth]
        a = bisect_left(times, tick/20)-1
        b = bisect_right(times, (2*tick+1)/40)-1
        check(0 <= a <= b and (2*tick+1)/40 < 24, 'labels')
        out.append([truth[a]['state'], truth[b]['state']])
    return np.asarray(out)


def summarize(p, y):
    hi = np.max(p, axis=1) >= .8
    out = dict(n=len(p), unresolved_eligible=int((~hi).sum()))
    for j, key in enumerate(('request', 'use')):
        target = y[:, j]
        correct = p.argmax(axis=1) == target
        actual = p[np.arange(len(p)), target]
        out[key] = dict(n=len(p), correct=int(correct.sum()), right80=int((hi & correct).sum()),
                        wrong80=int((hi & ~correct).sum()), log_loss=float(-np.log(actual).mean()),
                        brier=float(np.mean(1-2*actual+(p*p).sum(axis=1))))
    return out


def compare(actual, expected):
    if isinstance(expected, dict):
        check(actual.keys() == expected.keys(), 'summary keys')
        for key in expected:
            compare(actual[key], expected[key])
    elif type(expected) is float:
        check(abs(actual-expected) < 1e-12, 'score drift')
    else:
        check(actual == expected, 'count or pin mismatch')


def audit(folder):
    raw = (HERE/'dual121_weights.json').read_bytes().replace(b'\r\n', b'\n')
    check(sha256(raw).hexdigest() == PIN, 'numeric file')
    model = json.loads(raw)
    check(model['source'] == ARCHIVES['r05'][1] and model['files'] == f.pins(), 'provenance')
    records = runs(folder, 'r05')
    held = [r for r in records if r['split'] == 'test']
    families = Counter(r['family'] for r in held)
    check(len(held) == 36 and len(families) == 18 and set(families.values()) == {2}
          and not any(r['family'] in families for r in records if r['split'] != 'test'),
          'held-out families')
    x, indices, counts, omitted = design(held)
    probs = {}
    for name, width in WIDTHS.items():
        head = model['models'][name]
        check(head['temperature'] == model['scores'][name]['temperature'], 'calibration')
        probs[name] = predict(head, x[:, :width])
    y = labels(held, indices)
    report = dict(sha=PIN, eligible=counts, total=36*4*476,
                  models={name: summarize(p, y) for name, p in probs.items()})
    expected_x, expected_y, expected_counts = f.collect(folder, 'test')
    check(np.array_equal(x, expected_x) and np.array_equal(y, expected_y)
          and counts == expected_counts, 'original collection')
    compare(report, json.loads((HERE/'test121_result.json').read_bytes()))
    return report, omitted


if __name__ == '__main__':
    result, excluded = audit(Path(sys.argv[1]))
    print(result, excluded)
