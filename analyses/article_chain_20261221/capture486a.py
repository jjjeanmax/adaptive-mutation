"""Replay operation-only delivery. No test labels during prediction or raw export."""
from collections import Counter, defaultdict
from itertools import islice
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture485c as ref
from capture485c import old, inputs, tags, load, commit, seal_digest, require
from phase_delivery486 import Observer

RULES = ('legacy', 'joint', 'simple')
ARMS = ('full', 'primary', 'merged', 'split', 'shared_merged', 'shared_split')
CONTROL = dict(zip(ARMS, ref.PLANS))
KEYS = tuple(f'{a}/{r}' for a in ARMS for r in RULES)
SEAL = 'seal486a.json'
RESULT = 'results486a.json'


def forecast(line, shift, models):
    source, product, method = models
    clean, both, shared = (Observer(*models) for _ in range(3))
    # Independent old predictions are used for equality checks only.
    checks = [ref.step(line, plan, shift, source, product) for plan in ref.PLANS]
    streams = [bytearray() for _ in checks]
    out = bytearray()
    for i, (op, k) in enumerate(line):
        j = (i + shift) % 32
        primary = op if j >= 4 else None
        f, f1, f2 = clean.issue(i, op, op)
        p, m, s = both.issue(i, primary, op)
        p1, u, v = shared.issue(i, primary, op if j else None)
        require(f == f1 == f2 and p == p1)
        require(s == (p if primary else m) and v == (p if primary else u))
        for row, available in zip((f, p, m, s, u, v),
                                  (True, j >= 4, True, True, j != 0, j != 0), strict=True):
            require(len(row) == 3 and all(type(x) is int and 0 <= x < 64 and
                                           bool(x) == available for x in row))
            out.extend(row)
        for gen, buf, current in zip(checks, streams, (f, p, m), strict=True):
            key = next(gen)
            masks = bytes(len(ref.METHODS)) if key is None else method.choose(*key)
            buf.extend(masks)
            require(current == (masks[0], masks[ref.METHODS.index('joint')],
                                0 if key is None else key[2][2]))
        clean.finish(k)
        both.finish(k if primary else None)
        shared.finish(k if primary else None)
    require(all(next(g, False) is False for g in checks))
    return out.hex(), [b.hex() for b in streams]


def capture(smoke):
    source, product, method, meta = ref.fit()
    original = load('seal485c.json')
    require(original['training'] == meta and original['methods'] == list(ref.METHODS))
    docs, pins, prior, controls, old_pins = [], [], [], [], []
    for name, group, miss, shift, lines in islice(inputs(False), 3 if smoke else None):
        pair, check = [], {plan: [] for plan in ref.PLANS}
        for line in lines:
            row, previous = forecast(line, shift, (source, product, method))
            pair.append(row)
            for plan, encoded in zip(ref.PLANS, previous, strict=True):
                check[plan].append(encoded)
        control = (name, group, miss, shift, check)
        old_pins.append(seal_digest((control, lines)))
        controls.append(seal_digest(control))
        doc = (name, group, miss, shift, pair)
        docs.append(doc)
        pins.append(seal_digest((doc, lines)))
        prior.append(seal_digest(doc))
    require(len(docs) == (3 if smoke else 276))
    if not smoke:
        require(len(docs) == original['blocks'] and
                seal_digest(controls) == original['forecasts'] and
                seal_digest(old_pins) == original['observations'])
    return docs, pins, prior, meta


def parts(side, line, i, j):
    # All arms are scored on the same primary-channel gap neighbourhood.
    yield from tags(side, line, i, i > 0 and j == 4, j >= 4)
    lane = 'visible' if j >= 4 else 'hidden'
    yield lane
    if not j:
        yield 'joint_loss'
    if j == 31 and i + 1 < len(line):
        yield 'before_gap'
    if i and line[i] != line[i-1]:
        yield lane + '_transition'


def refs(t):
    yield '', 3 + t % 3
    yield 'oracle_', 6 + t % 3
    yield 'direct_', t - t % 3 + 2


def status(mask, target):
    return int(mask == target), int(mask != 0 and not mask & target), int(not mask)


def marginal(row, target, t):
    h, e, missing = status(row[t], target)
    data = dict(n=1, h=h, e=e, missing=missing)
    for prefix, ref_i in refs(t):
        h0, e0, _ = status(row[ref_i], target)
        for col, value in (('gain', h > h0), ('loss', h < h0), ('harm', e > e0),
                           ('fixed', e < e0 and not missing), ('dropped', e0 and missing),
                           ('changed', row[t] != row[ref_i])):
            data[prefix + col] = int(value)
    return data


def record(blocks, src, per):
    passed = list(map(old.valid, per))
    for t, by_q in enumerate(per):
        ok, six = passed[t], len(by_q) == 6
        possible = all(5 * x['missing'] <= x['n'] for x in by_q.values())
        require(possible or not ok)
        r = blocks[src + '/' + KEYS[t]]
        r.update(n=1, passed=int(ok), six=int(six), pass_six=int(six and ok),
                 possible=int(possible), possible_six=int(six and possible))
        for prefix, ref_i in refs(t):
            r[prefix + 'gained'] += int(ok and not passed[ref_i])
            r[prefix + 'lost'] += int(not ok and passed[ref_i])


def score(docs, prior):
    totals, blocks = defaultdict(Counter), defaultdict(Counter)
    bins = Counter()
    for doc, pin, case in zip(docs, prior, islice(inputs(True), len(docs)), strict=True):
        src, group, miss, shift, lines = case
        require(doc[:4] == case[:4] and seal_digest(doc) == pin)
        per = [defaultdict(Counter) for _ in KEYS]
        counts = Counter()
        for side, (line, encoded) in enumerate(zip(lines, doc[4], strict=True)):
            raw = bytes.fromhex(encoded)
            require(len(raw) == len(line) * len(KEYS))
            for i, q in enumerate(line):
                j = (i + shift) % 32
                row = raw[i*len(KEYS):(i+1)*len(KEYS)]
                require(bool(row[3]) == old.visible('4/32', i, shift))
                counts[q, row] += 1
                bins[src, tuple(parts(side, line, i, j)), q, row] += 1
        for (q, row), n in counts.items():
            for mask, group_q in zip(row, per, strict=True):
                h, e, missing = status(mask, 1 << q)
                group_q[q].update(n=n, correct=n*h, excluded=n*e, missing=n*missing)
        record(blocks, src, per)
    for (src, sections, q, row), n in bins.items():
        for t, key in enumerate(KEYS):
            stats = {k: v*n for k, v in marginal(row, 1 << q, t).items()}
            for section in sections:
                totals[f'{src}/{key}/{section}'].update(stats)
    return dict(totals=totals, blocks=blocks)


def audit(doc):
    seal = doc['seal']
    require(seal == load(SEAL) and seal['blocks'] == 276 and seal['keys'] == list(KEYS))
    b, c = load('results485b.json'), load('results485c.json')
    require(c['seal'] == load('seal485c.json') and seal['training'] == c['seal']['training'])
    totals, blocks = doc['totals'], doc['blocks']
    for src, n in (('r04', 24), ('r05', 36), ('r06', 216)):
        for t, key in enumerate(KEYS):
            path = f'{src}/{key}'
            block = blocks[path]
            require(block['n'] == n and block['passed'] <= block['possible'] <= n)
            for prefix, u in refs(t):
                base = blocks[f'{src}/{KEYS[u]}']
                require(block['passed'] == base['passed'] + block[prefix+'gained'] - block[prefix+'lost'])
            for col in ('n', 'h', 'e', 'missing'):
                total = totals[path+'/all'][col]
                for pieces in (('visible', 'hidden'), ('start', 'transition', 'ongoing'),
                               tuple(f'q{x}' for x in range(6))):
                    require(total == sum(totals.get(path+'/'+x, {}).get(col, 0) for x in pieces))
            arm, rule = key.split('/')
            if arm not in CONTROL or (rule == 'simple' and src == 'r06'):
                continue
            old_doc, name = (b, 'coarse_simple') if rule == 'simple' else (c, rule)
            old_path = f'{src}/{CONTROL[arm]}/{name}'
            for col in ('n', 'passed', 'six', 'pass_six'):
                require(block[col] == old_doc['blocks'][old_path][col])
            for k, r in old_doc['totals'].items():
                if k.startswith(old_path+'/'):
                    fresh = totals[path+k[len(old_path):]]
                    require(all(fresh[col] == r[col] for col in ('n', 'h', 'e', 'missing')))
    for path, r in totals.items():
        src, arm, rule, part = path.split('/')
        t = KEYS.index(arm+'/'+rule)
        require(r['h'] + r['e'] + r['missing'] <= r['n'])
        for prefix, u in refs(t):
            base = totals[f'{src}/{KEYS[u]}/{part}']
            require(r['n'] == base['n'] and
                    r['h'] == base['h'] + r[prefix+'gain'] - r[prefix+'loss'] and
                    r['e'] == base['e'] + r[prefix+'harm'] - r[prefix+'fixed'] - r[prefix+'dropped'])
        if arm in ('split', 'shared_split') and part == 'visible':
            require(r['changed'] == 0)


def main():
    require(sys.argv[1:] in (['--audit'], ['--collect'], ['--smoke'], ['--verify']))
    mode, result = sys.argv[1], HERE/RESULT
    if mode == '--audit':
        audit(load(RESULT))
        return
    create = mode == '--collect'
    if create:
        require(not result.exists() and not (HERE/SEAL).exists())
    docs, pins, prior, training = capture(mode == '--smoke')
    if mode == '--smoke':
        score(docs, prior)
        print('Technical check', len(pins))
        return
    meta = dict(keys=list(KEYS), training=training, forecasts=seal_digest(prior))
    seal = commit(pins, meta, SEAL) if create else load(SEAL)
    require(seal['observations'] == seal_digest(pins) and all(seal[k] == v for k,v in meta.items()))
    doc = dict(seal=seal, **score(docs, prior))
    audit(doc)
    if create:
        with result.open('x', encoding='utf8', newline='\n') as f:
            json.dump(doc, f, sort_keys=True, separators=(',', ':'))
            f.write('\n')
    require(load(RESULT) == doc)
    print('486a matched 485c controls and paired margins')


if __name__ == '__main__':
    main()
