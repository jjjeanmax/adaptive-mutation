"""Evaluate the sealed masks on both orders and the known routine controls."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture287 as c
from capture287 import HERE, a, b, base, check, verify_or_write
import score267b as labels

LOCK = '81003de3bd4cc02f4c8c1dff6e28b86c3bf053086e758b0b075593376cfbbebf'
DEST = HERE / 'scores287.json'
ARMS = ('original', 'pair', 'continued')


def totals():
    return defaultdict(Counter)


def point(row, bit, before, x):
    row['n'] += 1
    row['correct'] += x == bit
    row['excluded'] += not x & bit
    row['ambiguous'] += x.bit_count() > 1
    row['added'] += x == bit != before
    row['lost'] += x != bit == before
    row['changed'] += x != before
    row['new_exclusions'] += bool(before & bit) and not x & bit


def routine(controls):
    cases, groups = {}, totals()
    for name, entry in controls.items():
        rows = c.unpack(entry)
        group, _, rest = name.partition('/')
        if group == 'monitor':
            group += '/' + rest.split('/')[0]
        if group == 'first':
            group += '/' + rest.split('/')[1]
        cases[name] = counts = totals()
        for old, pair, chain, used in zip(*rows, strict=True):
            for arm, mask in zip(ARMS, (old, pair, chain), strict=True):
                point(counts[arm], 1, old, mask)
                counts[arm]['supported'] += used != 0
                counts[arm]['q1'] += mask == 2
        for arm in ARMS:
            groups[group + '/' + arm].update(counts[arm])
    check(len(cases) == 145 and groups['old/original']['n'] == 13500
          and groups['stress/original']['n'] == 30375)
    return dict(cases=cases, groups=groups)


def load():
    check(a.c.digest(c.DEST) == LOCK)
    doc = json.loads(c.DEST.read_bytes())
    check(doc['pins'] == c.pins() and doc['delivery'] is doc['corporate'] is None)
    return doc


def block(rows, cells, states, refs, masks, name, first, pairs, i, unique):
    old, current, flag = masks[0], masks[ARMS.index(name)], masks[3]
    for j, (q, before, now, reason) in enumerate(zip(states,old,current,flag,strict=True)):
        bit = 1 << q
        point(cells[q], bit, before, now)
        if j in first:
            point(rows['first'], bit, before, now)
        if reason and name != 'original' and (reason == 1 or name == 'continued'):
            point(rows['support' + str(reason)], bit, before, now)
        if before != now:
            check(before == 63)
            if unique is not None:
                key = (i, j)
                if now == bit:
                    unique['added'].add(key)
                    unique[f'q{q}'].add(key)
                    if refs[j][0] < refs[j][1]:
                        unique['window'].add(key)
                if not now & bit:
                    unique['excluded'].add(key)
    for k, cell in enumerate(cells):
        rows[f'q{k}'].update(cell)
        rows['all'].update(cell)
    for q, x, y, _ in pairs:
        check(states[x] == 0 and states[y] == q)
        ok = current[x] == 1 and current[y] == 1 << q
        for group in ('pairs', 'q03') if q == 3 else ('pairs',):
            rows[group]['n'] += 1
            rows[group]['correct'] += ok


def score(root):
    doc = load()
    prior = c.earlier.load(base.DEST, c.earlier.ARCHIVE, base.pins)
    labels.order.provenance(root)
    aggregate = {v: {name: defaultdict(totals) for name in ARMS} for v in labels.VIEWS}
    distinct = {v: {name: defaultdict(set) for name in ARMS} for v in labels.VIEWS}
    run_counts = {}
    for i, rec in enumerate(a.ARCH.m.source(root)):
        refs = labels.reference(rec)
        pairs, first = labels.groups(refs)
        tags = labels.order.ordering(rec)
        views = {v: labels.phases(refs, tags, v) for v in labels.VIEWS}
        for mode in b.MODES:
            key = f'{i}/{mode}'
            masks = c.unpack(doc['records'].pop(key))
            check(masks[0] == base.unpack(prior.pop(key))[1])
            for v, states in views.items():
                for name in ARMS:
                    cells = [Counter() for q in range(6)]
                    rows = aggregate[v][name][mode]
                    block(rows, cells, states, refs, masks, name, first, pairs, i,
                          distinct[v][name] if '/' in mode else None)
                    passed = labels.gate(cells)
                    check((passed is not None) == (i in c.f.trial.FULL))
                    if passed is not None:
                        check(passed == all(5 * r['correct'] >= 4 * r['n'] and
                                            20 * r['excluded'] <= r['n'] for r in cells))
                        run_counts[f'{v}/{name}/{key}'] = [
                            [r['n'],r['correct'],r['excluded']] for r in cells]
                        rows['gates']['passed'] += passed
                        for q, r in enumerate(cells):
                            if 5*r['correct'] < 4*r['n']:
                                rows['failures'][f'q{q}/rate'] += 1
                            if 20*r['excluded'] > r['n']:
                                rows['failures'][f'q{q}/excluded'] += 1
    check(not doc['records'] and not prior)
    out = {}
    for view, by_arm in aggregate.items():
        out[view] = {}
        for arm, by_mode in by_arm.items():
            groups = defaultdict(totals)
            for mode, rows in by_mode.items():
                check(rows['all']['n'] == 6088 and rows['first']['n'] == 93
                      and rows['pairs']['n'] == 524 and rows['q03']['n'] == 3)
                for k in (mode.partition('/')[0], 'all_192') if '/' in mode else (mode,):
                    for label, counts in rows.items():
                        groups[k][label].update(counts)
                    groups[k]['gates']['all_four'] += rows['gates']['passed'] == 4
            out[view][arm] = dict(groups=groups, distinct={
                k: len(z) for k,z in distinct[view][arm].items()})
    return dict(archive=out, runs=run_counts, controls=routine(doc['controls']),
                delivery=None, corporate=None, forecasts=LOCK,
                scorer=a.c.digest(Path(__file__)), reference=a.c.digest(Path(labels.__file__)),
                order=a.c.digest(Path(labels.order.__file__)))


if __name__ == '__main__':
    check(len(sys.argv) == 2 or sys.argv[2:] == ['--write'])
    print(verify_or_write(DEST, score(Path(sys.argv[1])), len(sys.argv) == 3))
