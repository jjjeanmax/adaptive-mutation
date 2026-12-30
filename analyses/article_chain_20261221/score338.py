"""Verify the sealed streams before reading grades. Export aggregates only."""
from collections import Counter
from hashlib import sha256
from math import fsum
from pathlib import Path
from random import Random
import gc
import json
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from capture338 import forecasts, NAMES, HERE, LOCK, verify
from stage338 import folder, restore, pairs
from capture217b import check, save
from score217b import labels_from, paired as partition
from score291 import performance, paired, decision

OUT = HERE / 'score338.json'
SEED, REPLICATES = 338, 2000
METHODS = ('activity', 'bag', 'order', 'loss', 'cal_activity', 'cal_order')
CONTRASTS = tuple((name, 'activity') for name in METHODS[1:]) + (
    ('order', 'bag'), ('cal_order', 'cal_activity'))


def percentile(ordered, percent):
    """Linear interpolation between consecutive order statistics."""
    i, r = divmod((len(ordered) - 1) * percent, 1000)
    return ((1000 - r) * ordered[i] + r * ordered[i + 1]) / 1000


def bootstrap(sizes):
    """One draw samples whole organizations, preserving all paired forecasts."""
    rng = Random(SEED)
    result = []
    for _ in range(REPLICATES):
        indexes = [rng.randrange(len(sizes)) for _ in sizes]
        result.append((indexes, sum(sizes[i] for i in indexes)))
    return result


def contrast(candidate, control, sizes, draws):
    # Tied probabilities are failures for the strict inequality, never dropped.
    deltas = [int(x) - int(y) for x, y in zip(candidate, control, strict=True)]
    counts = [sum(deltas[i] for i in indexes) for indexes in sizes.values()]
    rates = [n / len(indexes) for n, indexes in zip(counts, sizes.values(), strict=True)]
    pooled, macro = [], []
    for indexes, total in draws:
        pooled.append(sum(counts[i] for i in indexes) / total)
        macro.append(fsum(rates[i] for i in indexes) / len(indexes))

    def summary(value, distribution):
        ordered = sorted(distribution)
        return dict(delta=value, ci95=[percentile(ordered, p) for p in (25, 975)])

    return dict(wins=deltas.count(1), losses=deltas.count(-1), unchanged=deltas.count(0),
                by_pair=summary(sum(counts) / len(deltas), pooled),
                by_org=summary(fsum(rates) / len(rates), macro))


def panel(mixed, stream, methods):
    """Oriented TP/BP pairs, one independent resampling unit per organization."""
    check(len(mixed) == 1054 and all(a[0] == b[0] for a, b in mixed), 'mixed population')
    sizes = {org: [] for org in sorted({a[0] for a, _ in mixed})}
    for i, (a, _) in enumerate(mixed):
        sizes[a[0]].append(i)
    draws = bootstrap([len(indexes) for indexes in sizes.values()])
    events = {name: {} for name in ('right', 'strict')}
    for i, name in enumerate(NAMES):
        scores = [(stream[a][i], stream[b][i]) for a, b in mixed]
        events['right'][name] = [p > q for p, q in scores]
        events['strict'][name] = [decision(p) == 'TP' and decision(q) == 'BP' for p, q in scores]
        baseline = methods[name]['pairs']
        check(sum(events['right'][name]) == baseline['order']['right'] and
              sum(events['strict'][name]) == baseline['strict']['correct'], 'paired accounting')

    def aggregate(flags):
        rates = [sum(flags[i] for i in indexes) / len(indexes) for indexes in sizes.values()]
        return dict(by_pair=sum(flags) / len(flags), by_org=fsum(rates) / len(rates))

    result = dict(n=len(mixed), orgs=len(sizes))
    for label, rows in events.items():
        result[label] = dict(
            rates={name: aggregate(flags) for name, flags in rows.items()},
            contrasts={a + '_minus_' + b: contrast(rows[a], rows[b], sizes, draws)
                       for a, b in CONTRASTS})
    return result


def run(target):
    check(tuple(NAMES) == METHODS, 'model order')
    stamp = sha256(LOCK.read_bytes()).hexdigest()
    seal = verify()
    (prior, ends, data), digest = restore(folder())
    check(digest == seal['cache'], 'observation cache changed')
    del prior, ends
    groups = pairs(data)
    grades = labels_from(target, data)
    del data
    composition, mixed, trim = partition(grades, groups)
    del groups
    gc.collect()
    previous = json.loads((HERE / 'score291.json').read_bytes())
    cases = Counter(grades.values())
    check(composition == previous['composition'] and cases == previous['cases'],
          'different verdicts or pairing')
    results = {}
    for lag in (1, 7):
        stream = forecasts(lag)
        check(stream.keys() == grades.keys() and all(len(v) == len(NAMES) for v in stream.values()),
              'forecast population')
        methods = {}
        for i, name in enumerate(NAMES):
            m = performance(grades, stream, i)
            m['pairs'] = paired(mixed, stream, i)
            m['trim'] = paired(trim, stream, i)
            methods[name] = m
        check(methods['activity'] == previous['lag'][str(lag)]['methods']['activity'],
              'control differs from 291')
        results[lag] = dict(methods=methods, mixed=panel(mixed, stream, methods))
        del stream
        gc.collect()
    check(stamp == sha256(LOCK.read_bytes()).hexdigest() and verify() == seal,
          'changed while scoring')
    return dict(seal=stamp, composition=composition, cases=cases, lag=results,
                bootstrap=dict(unit='organization', seed=SEED, replicates=REPLICATES,
                               interval='percentile_linear_95', paired=True))


if __name__ == '__main__':
    check(len(sys.argv) in (2, 3) and sys.argv[2:] in ([], ['--write']), 'target [--write]')
    save(OUT, run(Path(sys.argv[1])), bool(sys.argv[2:]))
