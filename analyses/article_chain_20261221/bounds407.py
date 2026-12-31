"""Attainable per-metric bounds, without treating unresolved calls as labelled.

Compare exactly the already sealed 406 and exploratory 407B no0 assignment
decisions. Use all possible line allocations consistent with the complete log
of ordered responses and request codes. No imputed allocations enter inference.
"""
from bisect import bisect_right
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture407b import ARMS, c, records, require, seal_digest, verify_or_write

KEYS = ('base_wrong', 'test_wrong', 'delta_wrong', 'new_wrong',
        'base_right', 'test_right', 'delta_right', 'new_routine_exclusion',
        'base_first', 'test_first', 'delta_first', 'new_wrong_first')
INDICES = tuple((ARMS.index(p+'joint'), ARMS.index(p+'no0')) for p in ('', 'loss_'))


def plus(dest, key, v):
    if key not in dest:
        dest[key] = v
    else:
        lo, hi = dest[key]
        dest[key] = tuple(map(min, lo, v[0])), tuple(map(max, hi, v[1]))


def increment(forecasts, lane, target, first):
    values = []
    for ai, bi in INDICES:
        x, y = forecasts[ai], forecasts[bi]
        a, b = int(not x[lane]), int(not y[lane])
        i = int(x[lane] == target and not x[1-lane])
        j = int(y[lane] == target and not y[1-lane])
        new = int(b and not a)
        ex = int(not lane and (x[0] | x[1]) & 1 and not (y[0] | y[1]) & 1)
        values.extend((a, b, b-a, new, i, j, j-i, ex,
                       first*i, first*j, first*(j-i), first*new))
    return values


def bounds(row, out):
    # All requests, including those outside the scoring horizon, constrain
    # the allocation. Each arrival uses its true status only for evaluation.
    events = c.ref.direct(row)
    truth = row['truth']
    stamps = [item['time_s'] for item in truth]
    horizon = row['observation_end_s']
    seq = [(e['received_s'], i, e['status']) for i, e in events.items()]
    seq += [(e['time_s'], None, e) for e in row['clients']]
    seq.sort(key=lambda t: t[0])
    require(all(a[0] < b[0] for a, b in zip(seq, seq[1:])))
    zero = (0,)*(2*len(KEYS))
    states = {((None, None), -1): (zero, zero)}
    for t, i, value in seq:
        new = {}
        if i is None:
            k = c.ref.ACTORS.index(value['actor'])
            for (busy, last), interval in states.items():
                if busy[k] == value['status']:
                    free = (busy[0], None) if k else (None, busy[1])
                    plus(new, (free, last), interval)
        else:
            require((i in out) == (t < horizon) and type(value) is int)
            z = bisect_right(stamps, t)-1
            require(z >= 0)
            for (busy, last), interval in states.items():
                for k in (0, 1):
                    if busy[k] is not None:
                        continue
                    wait = (busy[0], value) if k else (value, busy[1])
                    v = interval
                    if t < horizon:
                        q = truth[z]['state'] if k else 0
                        first = int(k and z > 0 and last != z and t < stamps[z]+.25)
                        change = increment(out[i][0], k, 1 << q, first)
                        v = tuple(tuple(map(int.__add__, values, change)) for values in interval)
                    plus(new, (wait, z if k else last), v)
        require(0 < len(new) <= 65536)
        states = new
    total = {}
    for (busy, _), v in states.items():
        require(busy == (None, None))
        plus(total, 0, v)
    low, high = total[0]
    return {prefix+k+suffix: x for suffix, vector in (('_min', low), ('_max', high))
            for prefix, section in (('', vector[:len(KEYS)]), ('loss_', vector[len(KEYS):]))
            for k, x in zip(KEYS, section, strict=True)}


def main():
    dataset = list(records())
    signatures, summary = dataset.pop()
    seal = json.loads((HERE/'seal407b.json').read_bytes())
    require(seal['summary'] == summary and seal['observations'] == seal_digest(signatures))
    results = {k: Counter() for k in ('r04', 'r05', 'r06', 'total')}
    for name, _, row, _, out in dataset:
        interval = bounds(row, out)
        for part in (name, 'total'):
            results[part].update(interval)
    verify_or_write('bounds407.json', results)
    print(results['total']['new_wrong_max'], results['total']['delta_first_min'])


if __name__ == '__main__':
    main()
