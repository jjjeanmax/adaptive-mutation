"""Offline accounting of 489B from JSON only. No estimator or fixture imports.

Order statistics imply bounds on paired differences, not individual records.
The original clock digest cannot be reconstructed from them.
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
ARMS = ('plain', 'sham', 'tracked', 'inline')
RULES = ('background', 'forwarded', 'inline')
STAGES = ('commit', 'put_return', 'get', 'read', 'done')


def check(ok, where):
    if not ok:
        raise ValueError(where)


def load(name):
    return json.loads((HERE/(name+'.json')).read_bytes())


def digest(data):
    return sha256(json.dumps(data, separators=(',', ':')).encode()).hexdigest()


def design(d):
    rng, previous, pins = Random(48802), [], []
    three, four = defaultdict(Counter), defaultdict(Counter)
    for block in range(8):
        cells = list(range(16))
        rng.shuffle(cells)
        for cell in cells:
            i, j = divmod(cell, 2)
            mode, when = MODES[i], STARTS[j]
            x = rng.randrange(1, 1000000)
            p = mode+'/'+when
            values = [[2*x+1]+([3*x+7] if i else []), x+1, 7*x+13, [11*x+19] if i == 7 else []]
            index = block//2+cell
            seq = [ARMS[(index+k) % 3] for k in range(3)]
            if j:
                seq.reverse()
            seq.insert(index % 4, 'inline')
            if block % 2:
                seq.reverse()
            old = [s for s in seq if s != 'inline']
            three[p]['/'.join(old)] += 1
            four[p]['/'.join(seq)] += 1
            previous.append(digest([mode, when, x, old, [values]*3]))
            pins.append(digest([mode, when, x, seq, [values]*4]))
    seal = load('seal489b')
    check(d['seal'] == seal and seal['blocks'] == 128 and seal['n'] == 8 and
          seal['observations'] == digest(pins) and 0 < seal['resolution'] < .008 and
          tuple(seal['arms']) == ARMS and tuple(seal['rules']) == RULES, '489B seal')
    check(load('seal488c')['observations'] == digest(previous), '488C inputs')
    check(d['orders'] == four and d['control']['orders'] == three, 'order')
    for cell in four.values():
        for a, b in product(ARMS, repeat=2):
            if a != b:
                check(sum(n for seq, n in cell.items() if seq.index(a) < seq.index(b)) == 4, (a, b))


def quantiles(row, size=8):
    n, lo, med, p95, hi = row
    check(n == size and all(type(x) is int for x in row) and lo <= med <= p95 <= hi and
          (size > 19 or p95 == hi), row)
    return row[1:]


def addition(left, right, total, p):
    # If left_i+right_i=total_i, translating either marginal gives quantile bounds.
    for a, b, c in zip(left, right, total, strict=True):
        check(max(a+right[0], b+left[0]) <= c <= min(a+right[-1], b+left[-1]), p)


def signs(stats, count, p):
    for x, rank in zip(stats, (1, 4, 8, 8)):
        check((x > 0) == (rank > 8-count), (p, stats, count))


def times(doc, p):
    ns = doc['ns']
    def q(t):
        return quantiles(ns[p+'/'+t])
    for arm in ARMS:
        commit, put, seen, read, done = (q(s+'/'+arm) for s in STAGES)
        for a, b, c, e, f in zip(commit, put, seen, read, done, strict=True):
            check(0 <= a <= b and a <= c <= e <= f and (not p.endswith('/later') or
                  e-c >= 15000000), (p, arm))
        if arm != 'inline':
            for stage in STAGES:
                addition(q(stage+'/'+arm), q(stage+'/inline-'+arm), q(stage+'/inline'), (p, arm, stage))
    delay = q('thread_delay')
    check(delay[0] >= 0, p)
    addition(q('inline/retire'), delay, q('forwarded/retire'), p)
    for metric in ('put_margin', 'get_margin', 'read_margin'):
        addition(q('forwarded/'+metric), delay, q('inline/'+metric), p)


def outcomes(doc, p, k):
    key = p+'/'+k
    r = doc['retire'][key]
    def q(s):
        return quantiles(doc['ns'][key+'/'+s])
    n, ok, own, both = (r[x] for x in ('n', 'ok', 'before', 'strict'))
    check(all(type(x) is int and x >= 0 for x in r.values()) and
          n == 8 == ok+r['early']+r['late']+r['uncertain'], key)
    stages = ('before_put', 'during_put', 'after_put')
    check(sum(r['raw_'+v] for v in stages) == n and sum(r[v] for v in stages) == ok and
          all(r[v] <= r['raw_'+v] for v in stages), key)
    # P (entry into put) cannot precede U (upper commit bound).
    check(r['early_before_put'] == r['early'] and
          r['raw_before_put'] >= r['early']+r['uncertain']+r['before_put'] and
          r['before_put']+r['during_put'] <= r['before_get'] <= own <= ok, key)
    for arm in ARMS[:2]:
        ctl, pair = r['before_'+arm], r['own_'+arm]
        check(own+ctl-ok <= pair <= min(own, ctl) <= max(own, ctl) <= ok, key)
    check(r['own_plain']+r['own_sham']-own <= both <= min(r['own_plain'], r['own_sham']), key)
    lag, put, seen, read = map(q, ('retire', 'put_margin', 'get_margin', 'read_margin'))
    check(all(a <= b <= c for a, b, c in zip(put, seen, read)), key)
    signs(put, r['raw_before_put'], key)
    for delay, rank in zip(lag, (1, 4, 8, 8)):
        check((delay < 0) == (rank <= r['early']+r['uncertain']) and
              (delay < 250000000 or rank > n-r['late']), key)
    if ok == n:
        signs(seen, r['before_get'], key)
        signs(read, own, key)
    if k == 'background':
        ctl = doc['control']
        old = p+'/scope'
        for arm in ARMS[:2]:
            c = ctl[arm]['retire'][old]
            check(all(r[v] == c[v] for v in ('n', 'early', 'uncertain', 'ok', 'late', 'before'))
                  and r['own_'+arm] == c['paired'] and r['before_'+arm] == c['before_control'], key)
            check(ctl[arm]['ns'][old] == doc['ns'][key+'/retire'] and
                  ctl[arm]['ns'][p+'/control'] == doc['ns'][p+'/commit/'+arm] and
                  ctl[arm]['ns'][p+'/instrumented'] == doc['ns'][p+'/commit/tracked'], key)
        check(both == ctl['triple'][old]['strict'], key)
    if k != 'inline':
        changes = doc['change'][key]
        for metric in ('ok', 'before', 'strict', 'before_put', 'before_get'):
            gain, loss = changes[metric+'_gain'], changes[metric+'_loss']
            value = doc['retire'][p+'/inline'][metric]
            check(min(gain, loss) >= 0 and value-gain == r[metric]-loss >= 0 and
                  r[metric]+gain <= n, (key, metric))


def verify(d):
    design(d)
    check(len(d['ns']) == 816 and len(d['retire']) == 48 and len(d['change']) == 32, 'dimensions')
    for arm in ARMS:
        for kind, ms, n in [('timer', 8, 112), ('timer', 270, 16), ('timer', 300, 16),
                            ('timer', 315, 16), ('sleep', 15, 64), ('sleep', 270, 16)]:
            p = f'{arm}/{kind}/{ms}/'
            duration = quantiles(d['ns'][p+'duration'], n)
            slack = quantiles(d['ns'][p+'slack'], n)
            check(duration[0] >= ms*1000000 and slack[0] >= 0, p)
            if kind == 'sleep':
                check(all(a-b == ms*1000000 for a, b in zip(duration, slack)), p)
            if arm != 'inline':
                for suffix in ('duration', 'slack'):
                    check(d['ns'][p+suffix] == d['control']['timer_ns'][p+suffix], p)
    for p in d['orders']:
        times(d, p)
        for rule in RULES:
            outcomes(d, p, rule)


def report(d):
    for modes in (MODES[:6], MODES[6:7], MODES[7:]):
        for start, k in product(STARTS, RULES):
            paths = [m+'/'+start+'/'+k for m in modes]
            r = sum((Counter(d['retire'][p]) for p in paths), Counter())
            print(modes[0], start, k, dict(r))
            if k != 'inline':
                print('change', dict(sum((Counter(d['change'][p]) for p in paths), Counter())))
    for arm in ARMS[:3]:
        for stage in STAGES:
            rows = [d['ns'][m+'/near/'+stage+'/inline-'+arm] for m in MODES[:6]]
            print(arm, stage, 'range ns', min(v[1] for v in rows), max(v[-1] for v in rows))


def main():
    d = load('results489b')
    verify(d)
    for row, key, wrong in [(d['retire']['detached/near/inline'], 'early_before_put', 0),
                             (d['change']['copy/near/background'], 'strict_gain', 8)]:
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
    print('Logical seals and aggregate constraints passed. Both corruptions rejected.')


if __name__ == '__main__':
    main()
