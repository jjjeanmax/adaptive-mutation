"""Commit predictions before scoring. The output contains no per-case data."""
import argparse
from collections import Counter, defaultdict
from hashlib import file_digest, sha256
from itertools import groupby
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'outside_outcomes' / 'soc81'))
import repeat81 as old
from repeat81 import base, check, TP, BP, FP
import phase_case_context as pc

LOCK = HERE / 'frozen148.json'
CONTEXT = ('context', 'day', 'tenth', 'empty')
MODELS = ('base', 'present', 'repeat') + CONTEXT


def read(path):
    def pin():
        with path.open('rb') as f:
            check(file_digest(f, 'sha256').hexdigest() == base.SHA, 'wrong CSV')
    pin()
    with path.open(encoding='utf-8-sig', newline='') as f:
        cases, first, labels, excluded, n = old.read(f)
    pin()
    check(n == 4147992 and len(cases) == len(labels) == 303220, 'incomplete data')
    print(n, 'rows,', len(labels), 'cases', flush=True)
    organizations, cache = defaultdict(list), {}
    while cases:
        (org, case), rows = cases.popitem()
        t = first.pop((org, case))
        sig = tuple(sorted({s for ts, _, s, _ in rows if ts == t}))
        obj = frozenset(o for ts, _, _, o in rows if ts == t and o and o not in excluded)
        organizations[org].append((t, case, pc.Observation(cache.setdefault(sig, sig), obj)))
    return organizations, labels


def extract(organizations):
    keys, codes = {}, {}
    for org, records in organizations.items():
        history, delayed, loss = pc.History(), pc.History(base.DAY), pc.History()
        seen = 0
        for t, group in groupby(sorted(records), key=lambda r: r[0]):
            rows = list(group)
            items = [r[2] for r in rows]
            skip = [i for i in range(len(rows)) if (seen + i + 1) % 10 == 0]
            levels = zip(history.observe(t, items), delayed.observe(t, items),
                         loss.observe(t, items, omit=skip), [int(bool(x.objects)) for x in items],
                         strict=True)
            for (_, case, item), states in zip(rows, levels, strict=True):
                key = org, case
                check(key not in keys, 'case repeated')
                check(all(states[0] in pc.compatible(s, False) for s in states), 'lost context')
                keys[key], codes[key] = item.signature, states
            seen += len(rows)
    return keys, codes


def fit(train, keys, codes):
    check(all(base.sample(k[0]) == 'fit' and y in (0, 1) for k, y in train.items()),
          'forbidden fit label')
    plain, total = base.train(train, keys)
    tables = [defaultdict(lambda: [0, 0]) for _ in range(3)]
    for k, y in train.items():
        c = codes[k][0]
        for table, f in zip(tables, (int(c > 0), int(c > 1), c)):
            pair = table[keys[k], f]
            pair[0] += y
            pair[1] += 1
    return plain, total, tables


def predict(sig, states, model):
    plain, total, (presence, repeat, context) = model
    fallback = tuple(plain.get(sig, total))

    def estimate(table, f):
        hits, n = table.get((sig, f), (0, 0))
        return (hits, n, True) if n >= 20 else (*fallback, False)

    c = states[0]
    preds = [(*fallback, sig in plain), estimate(presence, int(c > 0)),
             estimate(repeat, int(c > 1))]
    rates = {i: estimate(context, i) for i in range(4)}
    preds.extend(rates[s] for s in states)
    bounds = {i: p[:2] for i, p in rates.items()}
    guarded = [pc.guarded(s, bounds, complete=i == 0) for i, s in enumerate(states)]
    check(all(mask & guarded[0] == guarded[0] for mask in guarded), 'lost compatible answer')
    return preds, guarded


def forecast(train, keys, codes):
    model = fit(train, keys, codes)
    digest = sha256()
    counts = Counter()
    preds = {name: {} for name in MODELS}
    guards = {name: {} for name in CONTEXT}
    for k in sorted(keys):
        side = base.sample(k[0])
        if side == 'fit':
            continue
        counts[side] += 1
        p, g = predict(keys[k], codes[k], model)
        for name, value in zip(MODELS, p, strict=True):
            preds[name][k] = value
        for name, mask in zip(CONTEXT, g, strict=True):
            guards[name][k] = mask
        row = json.dumps([k, keys[k], codes[k], p, g], separators=(',', ':'))
        digest.update((row + '\n').encode())
    sources = (Path(__file__), HERE / 'PLAN148.md', Path(pc.__file__), Path(old.__file__),
               Path(base.__file__), Path(sys.modules['guide'].__file__))
    pins = {f.name: sha256(f.read_bytes().replace(b'\r\n', b'\n')).hexdigest() for f in sources}
    lock = dict(source=base.SHA, code=pins, counts=dict(counts), fit=len(train),
                predictions_sha256=digest.hexdigest())
    return lock, preds, guards


def run(path, create=False):
    organizations, labels = read(path)
    keys, codes = extract(organizations)
    del organizations
    train = {k: int(labels[k] == TP) for k in keys
             if base.sample(k[0]) == 'fit' and labels[k] != FP}
    lock, preds, guards = forecast(train, keys, codes)
    if create:
        with LOCK.open('x', encoding='utf-8', newline='\n') as f:
            f.write(json.dumps(lock, indent=2, sort_keys=True) + '\n')
    check(json.loads(LOCK.read_bytes()) == lock, 'prediction or source drift')
    print('Verified', lock['predictions_sha256'])
    if not create:
        return keys, codes, preds, guards, labels


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('csv', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    run(args.csv, args.write)
