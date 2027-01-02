"""Reconstruct logical inputs for 488B and C. Only local aggregate JSONs.

No harness imports or clock replay. Check necessary order-statistic bounds,
pair/triple identities and the reported totals for this frozen series.
"""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random

HERE = Path(__file__).resolve().parent
MODES = ('single', 'paused', 'child', 'copy', 'cache', 'chain', 'detached', 'background')
STARTS = ('near', 'later')
ARMS = ('plain', 'sham', 'tracked')
RULES = ('root', 'tasks', 'released', 'scope')


def check(ok, where):
    if not ok:
        raise ValueError(where)


def load(name):
    return json.loads((HERE/(name+'.json')).read_bytes())


def digest(data):
    return sha256(json.dumps(data, separators=(',', ':')).encode()).hexdigest()


def rebuild(doc):
    rng, old, new, orders = Random(48802), [], [], defaultdict(Counter)
    for i in range(8):
        cells = list(range(16))
        rng.shuffle(cells)
        for j in cells:
            m, s = divmod(j, 2)
            mode, start = MODES[m], STARTS[s]
            x = rng.randrange(1, 1000000)
            values = [[2*x+1]+([3*x+7] if m else []), x+1, 7*x+13, [11*x+19] if m == 7 else []]
            seq = [ARMS[(i//2+j+k) % 3] for k in range(3)]
            if (i+j) % 2:
                seq.reverse()
            orders[mode+'/'+start]['/'.join(seq)] += 1
            old.append(digest([mode, start, x, bool((i+m+s) % 2), values, values]))
            new.append(digest([mode, start, x, seq, [values]*3]))
    seal = load('seal488c')
    check(doc['seal'] == seal and seal['blocks'] == 128 and seal['n'] == 8 and
          seal['observations'] == digest(new) and 0 < seal['resolution'] < .008, '488C inputs')
    check(digest(old) == load('seal488b')['observations'], '488B inputs')
    check(doc['orders'] == orders, 'order')
    for orders_here in orders.values():
        for a, b in product(ARMS, repeat=2):
            if a != b:
                check(sum(n for seq, n in orders_here.items() if seq.index(a) < seq.index(b)) == 4,
                      (a, b))


def quantiles(row, size=8):
    n, lo, med, p95, hi = row
    check(n == size and all(type(x) is int for x in row) and lo <= med <= p95 <= hi and
          (n > 19 or p95 == hi), row)
    return row[1:]


def timers(doc):
    # Seven short timers per eight modes, plus one each in paused and background.
    rows = doc['timer_ns']
    check(len(rows) == 36, 'timer rows')
    for arm in ARMS:
        for kind, ms, n in [('timer', 8, 112), ('timer', 270, 16), ('timer', 300, 16),
                            ('timer', 315, 16), ('sleep', 15, 64), ('sleep', 270, 16)]:
            p = f'{arm}/{kind}/{ms}/'
            duration = quantiles(rows[p+'duration'], n)
            slack = quantiles(rows[p+'slack'], n)
            check(duration[0] >= ms*1000000 and slack[0] >= 0, p)
            if kind == 'sleep':
                check(all(a-b == ms*1000000 for a, b in zip(duration, slack)), p)


def addition(x, y, z, p):
    # For paired observations x+y=z, quantiles obey both translated bounds.
    for a, b, c in zip(x, y, z, strict=True):
        check(max(a+y[0], b+x[0]) <= c <= min(a+y[-1], b+x[-1]), p)


def verify(doc):
    rebuild(doc)
    timers(doc)
    check(len(doc['cost_ns']) == len(doc['signs']) == 48 and len(doc['triple']) == 64, 'shape')
    for mode, start in product(MODES, STARTS):
        p = mode+'/'+start
        rows = [doc[arm] for arm in ARMS[:2]]
        expected = dict(n=8, retained=8, read=8, writes=8 if mode == 'single' else 16,
                        extra=8 if mode == 'background' else 0, test_first=4)
        wall = {}
        for arm, part in zip(ARMS, rows):
            check(part['observed'][p] == expected, p)
            wall[arm] = quantiles(part['ns'][p+'/control'])
            for k in ('instrumented', 'slack', *RULES):
                check(part['ns'][p+'/'+k] == rows[0]['ns'][p+'/'+k], (p, k))
            check(part['ns'][p+'/cost'] == doc['cost_ns'][p+'/tracked-'+arm], p)
            first = quantiles(part['ns'][p+'/first_cost'])
            if mode == 'single':
                check(first == quantiles(part['ns'][p+'/cost']), p)
        wall['tracked'] = quantiles(rows[0]['ns'][p+'/instrumented'])
        # Minimum useful schedule. Exclude unrelated work after the second write.
        floor = dict(single=0, paused=270, chain=16).get(mode, 8)
        check(min(x[0] for x in wall.values()) >= floor*1000000, p)
        slack = quantiles(rows[0]['ns'][p+'/slack'])
        check(slack[0] >= (15000000 if start == 'later' else 0), p)
        cost = {}
        for a, b in [('tracked', 'plain'), ('tracked', 'sham'), ('sham', 'plain')]:
            key = p+'/'+a+'-'+b
            v = cost[a, b] = quantiles(doc['cost_ns'][key])
            signs = doc['signs'][key]
            neg, zero = signs['negative'], signs['zero']
            check(neg >= 0 and zero >= 0 and neg+zero <= signs['n'] == 8, key)
            for x, rank in zip(v, (1, 4, 8, 8)):
                check((x < 0) == (rank <= neg) and (x <= 0) == (rank <= neg+zero), key)
            addition(v, wall[b], wall[a], key)
        addition(cost['tracked', 'sham'], cost['sham', 'plain'], cost['tracked', 'plain'], p)
        for rule in RULES:
            k = p+'/'+rule
            left, right = [row['retire'][k] for row in rows]
            low, med, _, high = quantiles(rows[0]['ns'][k])
            check(all(left[t] == right[t] for t in
                      ('early', 'ok', 'late', 'uncertain', 'before', 'after')), k)
            for arm, r in zip(ARMS, (left, right)):
                ok, b, c, both = (r[t] for t in ('ok', 'before', 'before_control', 'paired'))
                neg = r['early']+r['uncertain']
                check(all(type(v) is int and v >= 0 for v in r.values()) and
                      r['n'] == 8 == ok+r['late']+neg and b+r['after'] == ok and
                      b+c-ok <= both <= min(b, c) <= max(b, c) <= ok, k)
                check((low < 0) == (neg > 0) and (med < 0) == (neg >= 4) and
                      (high < 0) == (neg == 8) and (high < 250000000 or r['late']), k)
                check((high >= slack[0] or b == ok) and (low < slack[-1] or b == 0), k)
                check(high+cost['tracked', arm][-1] >= 0 or c == ok, k)
            count = doc['triple'][k]
            a, b = left['paired'], right['paired']
            check(count['n'] == 8 and max(0, a+b-left['before']) <= count['strict'] <= min(a, b), k)


def report(d):
    def total(table, k, modes, starts):
        return sum((Counter(table[m+'/'+s+'/'+k]) for m, s in product(modes, starts)), Counter())

    print('rule, n, early, late, ok, near-before, near-paired-plain, near-paired-sham, near-strict, later-strict')
    for k in RULES:
        main = MODES[:6]
        a, b = d['plain']['retire'], d['sham']['retire']
        r = total(a, k, main, STARTS)
        print(k, *(r[t] for t in ('n', 'early', 'late', 'ok')), total(a, k, main, ('near',))['before'],
              *(total(table, k, main, ('near',))['paired'] for table in (a, b)),
              *(total(d['triple'], k, main, (s,))['strict'] for s in STARTS))
    for mode in MODES[6:]:
        print(mode, dict(total(d['plain']['retire'], 'scope', [mode], STARTS)))
    for suffix in ('tracked-plain', 'tracked-sham', 'sham-plain'):
        keys = [m+'/'+s+'/'+suffix for m, s in product(MODES[3:6], STARTS)]
        print(suffix, 'copy/cache/chain negative/48, min ns, max ns',
              sum(d['signs'][k]['negative'] for k in keys),
              min(d['cost_ns'][k][1] for k in keys), max(d['cost_ns'][k][-1] for k in keys))


def main():
    d = load('results488c')
    verify(d)
    for row, key, wrong in [(d['triple']['copy/near/scope'], 'strict', 1),
                             (d['timer_ns']['tracked/timer/8/duration'], 1, 7999900)]:
        previous, row[key] = row[key], wrong
        try:
            verify(d)
        except ValueError:
            pass
        else:
            raise RuntimeError('missed corruption')
        finally:
            row[key] = previous
    report(d)
    print('Both logical seals verified. Two corruptions rejected. Original timestamps unavailable.')


if __name__ == '__main__':
    main()
