"""Rebuild logical seals and necessary time bounds from 488B summaries only."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random

HERE = Path(__file__).resolve().parent
MODES = ('single', 'paused', 'child', 'copy', 'cache', 'chain', 'detached', 'background')
STARTS = ('near', 'later')
RULES = ('root', 'tasks', 'released', 'scope')


def check(ok, where):
    if not ok:
        raise ValueError(where)


def digest(x):
    return sha256(json.dumps(x, separators=(',', ':')).encode()).hexdigest()


def rebuild():
    rng, pins = Random(48802), []
    for i in range(8):
        order = list(product(range(8), range(2)))
        rng.shuffle(order)
        for j, k in order:
            x = rng.randrange(1, 1000000)
            writes = [2*x+1, 3*x+7] if j else [2*x+1]
            values = [writes, x+1, 7*x+13, [11*x+19] if j == 7 else []]
            pins.append(digest([MODES[j], STARTS[k], x, bool((i+j+k) % 2), values, values]))
    return digest(pins)


def verify(doc, seal):
    check(doc['seal'] == seal and seal['blocks'] == 128 and seal['n'] == 8 and
          seal['observations'] == rebuild() and tuple(seal['modes']) == MODES and
          tuple(seal['starts']) == STARTS and tuple(seal['rules']) == RULES, 'design')
    check([len(doc[k]) for k in ('observed', 'retire', 'ns')] == [16, 64, 144], 'scope')
    for mode, start in product(MODES, STARTS):
        p = mode+'/'+start
        check(doc['observed'][p] == dict(n=8, retained=8, read=8, writes=8 if mode == 'single' else 16,
                                         extra=8 if mode == 'background' else 0, test_first=4), p)

        def timing(k):
            n, lo, med, p95, hi = doc['ns'][p+'/'+k]
            check(n == 8 and lo <= med <= p95 == hi, (p, k))
            return lo, med, hi

        active, ctrl, delta, slack = map(timing, ('instrumented', 'control', 'cost', 'slack'))
        check(min(active[0], ctrl[0], slack[0]) >= 0, p)
        for x, y, d in zip(active, ctrl, delta):
            # Monotonicity of order statistics under elementwise inequalities.
            check(y+delta[0] <= x <= y+delta[2] and ctrl[0]+d <= x <= ctrl[2]+d, p)
        first = timing('first_cost')
        check(-ctrl[2] <= first[0] and first[2] <= active[2] and
              (mode != 'single' or first == delta), p)
        for k in RULES:
            key = p+'/'+k
            r = doc['retire'][key]
            n, ok, b, c, both = (r[t] for t in ('n', 'ok', 'before', 'before_control', 'paired'))
            check(all(type(v) is int and v >= 0 for v in r.values()) and
                  n == 8 == ok+r['late']+r['early']+r['uncertain'] and b+r['after'] == ok and
                  b+c-ok <= both <= min(b, c) <= max(b, c) <= ok, key)
            # Delay t-U is negative for early or uncertain, nonnegative otherwise.
            lo, med, hi = timing(k)
            neg = r['early']+r['uncertain']
            check((lo < 0) == (neg > 0) and (med < 0) == (neg >= 4) and (hi < 0) == (neg == 8), key)
            check((hi < 250000000 or r['late']) and (lo < 250000000 or r['late'] == 8), key)
            if hi < slack[0]:
                check(b == ok, key)
            if lo >= slack[2]:
                check(not b, key)
            # Control reading follows its own useful commit.
            if hi+delta[2] < 0:
                check(c == ok, key)


def main():
    doc, seal = (json.loads((HERE/(s+'488b.json')).read_bytes()) for s in ('results', 'seal'))
    verify(doc, seal)
    for row, key, wrong in [(doc['retire']['copy/near/scope'], 'paired', 1),
                             (doc['ns']['chain/near/cost'], 1, -50000000)]:
        old, row[key] = row[key], wrong
        try:
            verify(doc, seal)
        except ValueError:
            pass
        else:
            raise RuntimeError('missed mutation')
        finally:
            row[key] = old
    print('Logical seal matches. Two corruptions rejected. Clock digest needs original rows.')
    print('group rule n early late ok near_before near_control near_paired later_paired')
    for modes in (MODES[:6], MODES[:3], MODES[3:6], MODES[6:7], MODES[7:], MODES):
        for k in RULES:
            a, b = [sum((Counter(doc['retire'][m+'/'+s+'/'+k]) for m in modes), Counter()) for s in STARTS]
            print(modes[0]+'..'+modes[-1], k, *((a+b)[x] for x in ('n', 'early', 'late', 'ok')),
                  a['before'], a['before_control'], a['paired'], b['paired'])


if __name__ == '__main__':
    main()
