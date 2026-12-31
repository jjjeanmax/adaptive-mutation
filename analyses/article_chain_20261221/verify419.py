"""Rebuild 419 outcomes and untimed counts. Timed events are not replayed."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture419 import scenario

ARMS = ('control', 'late', 'early', 'direct', 'lost', 'slot')
MODELS = ARMS[1:]
ALL = set(range(6))


def check(ok, *where):
    if not ok:
        raise AssertionError(where)


def paths(sql):
    # Exact for the fixture grammar: each output is a permutation sum minus
    # two distinct members. Recover the remaining index without SQLite plans,
    # numeric perturbations, or the admission and scoring implementations.
    term = r'\(\?([123])\+\?([123])\+\?([123])\)-\?([123])-\?([123])'
    check(sql.startswith('SELECT '), sql)
    columns = []
    for expr in sql[7:].split(','):
        m = re.fullmatch('CASE WHEN ' + r'\?4 THEN ' + term + ' ELSE ' + term + ' END', expr)
        check(m is not None, expr)
        indices = []
        for offset in (5, 0):  # flag zero selects ELSE
            x, y, z, s, t = map(int, m.groups()[offset:offset+5])
            check({x, y, z} == {1, 2, 3} and s != t, expr)
            indices.append(6 - s - t - 1)
        columns.append(indices)
    check(len(columns) == 3, sql)
    return tuple(zip(*columns))


def prediction(support, targets, context):
    fields = {pair[1] for pair in support}
    if not fields or not fields.issubset(targets):
        return ALL, ALL
    options = {q for q, mask in zip((3, 5), targets) if mask in fields}
    return ({0} if context == 1 else options), options | {0}


def untimed(source, truth, restricted, targets, flag, hidden, context, late):
    rows, protected = source if source else ((), None)
    start = set(rows)
    end = {rows[flag]} if rows and not hidden else start
    if late:
        start = end
    first, _ = prediction(start, targets, context)
    final, blind = prediction(end, targets, context)
    phase = 0 if context == 1 else (3 if truth[1] == targets[0] else 5)
    actual = bool(truth[1] & restricted)
    predicted = {bool(pair[1] & protected) for pair in end} or {False, True}
    return dict(n=1, initial=start == {truth}, initial_unknown=not start,
                initial_ambiguous=len(start) > 1, initial_excluded=bool(start - {truth}) and truth not in start,
                exact=end == {truth}, unknown=not end, ambiguous=len(end) > 1,
                excluded=bool(end) and truth not in end, scope_correct=predicted == {actual},
                scope_wrong=actual not in predicted, initial_q=first == {phase},
                initial_q_excluded=phase not in first, conditional=final == {phase},
                q_excluded=phase not in final, unlinked=blind == {phase},
                unlinked_excluded=phase not in blind)


def reconstruct():
    counts = defaultdict(lambda: defaultdict(Counter))
    pairs = defaultdict(Counter)
    actual = []
    coverage = set()
    previous = None
    db = sqlite3.connect(':memory:')
    try:
        for gen, block, rev, kind, values, field, cmd, targets, cases, order in scenario(48):
            check(gen == len(actual) and sorted(order) == sorted(ARMS), gen)
            check(set(cases) == set(product((0, 1), (1, 62), (False, True))) and len(cases) == 8, gen)
            coverage.add((block, kind, rev))
            columns = paths(cmd)
            rows = tuple((1 << x, (1 << y) | (1 << z)) for x, y, z in columns)
            check(all(second in targets for _, second in rows), gen)
            check((rows[0] == rows[1]) == (kind < 2), gen)
            if rev:
                check(actual[-1][:2] == (values, cmd) and previous[1] != field, gen)
            receipts = []
            matched = defaultdict(dict)
            for i, (flag, context, hidden) in enumerate(cases):
                out = tuple(values[j] for j in columns[flag])
                check(db.execute(cmd, (*values, flag)).fetchone() == out, gen, i)
                receipts.append(out)
                truth = rows[flag]
                phase = 'q0' if context == 1 else ('q3', 'q5')[targets.index(truth[1])]
                signal = 'hidden' if hidden else 'visible'
                shape = 'fixed' if rows[0] == rows[1] else 'variable'
                groups = ['all', phase, shape, signal, phase+'_'+signal, shape+'_'+signal,
                          'first' if i == 0 else 'repeat', 'renewed' if rev else 'new',
                          'equal' if len(set(values)) == 1 else 'unequal']
                if block == 0:
                    groups.append('first_block')
                for arm in MODELS:
                    source = {'lost': None, 'slot': previous}.get(arm, (rows, field))
                    entry = untimed(source, truth, field, targets, flag, hidden, context, arm == 'late')
                    for g in groups:
                        counts[g][arm].update(entry)
                    matched[arm, flag, hidden][context] = entry
            for (arm, _, _), contexts in matched.items():
                for key in ('n', 'conditional', 'unlinked'):
                    pairs[arm][key] += int(all(x[key] for x in contexts.values()))
            actual.append((values, cmd, dict.fromkeys(order, receipts)))
            previous = rows, field
    finally:
        db.close()
    check(coverage == set(product(range(48), range(4), range(2))), 'incomplete design')
    encoded = json.dumps(actual, sort_keys=True, separators=(',', ':')).encode()
    return sha256(encoded).hexdigest(), counts, pairs


def timing_invariants(report):
    groups = report['groups']
    partitions = [('first', 'repeat'), ('equal', 'unequal'), ('new', 'renewed'),
                  ('fixed', 'variable'), ('hidden', 'visible'), ('q0', 'q3', 'q5'),
                  ('idle', 'busy', 'uncertain')]
    splits = [('all', parts) for parts in partitions]
    for names in (('q0', 'q3', 'q5'), ('fixed', 'variable')):
        for name in names:
            splits.append((name, (name+'_visible', name+'_hidden')))
        for label in ('visible', 'hidden'):
            splits.append((label, tuple(name+'_'+label for name in names)))
    for arm in MODELS:
        for whole, parts in splits:
            for k, n in groups[whole][arm].items():
                total = sum(groups.get(g, {}).get(arm, {}).get(k, 0) for g in parts)
                check(n == total, 'partition', whole, parts, arm, k, n, total)
        for key, n in groups['both_busy'][arm].items():
            check(n <= groups['busy'][arm][key], arm, 'both_busy', key)
        pair = report['pairs'][arm]
        check(pair['conditional_read'] <= pair['conditional_use'] <= pair['conditional'], arm)
        for k, n in pair.items():
            positive = groups['q0'][arm][k]
            negative = groups['q3'][arm][k] + groups['q5'][arm][k]
            check(max(0, positive + negative - pair['n']) <= n <= min(positive, negative), arm, k)
    for name, arms in groups.items():
        for arm, x in arms.items():
            where = (name, arm)
            check(all(type(n) is int and 0 <= n <= x['n'] for n in x.values()), where)
            for key, n in x.items():
                if '_read' in key:
                    check(n <= x[key.replace('_read', '_use')], where, key)
            for stop in ('read', 'use'):
                key = 'exact_'+stop
                strict = x[key]
                own = x['own_'+stop]
                anchors = [x[a+'_'+stop] for a in ('prep', 'enqueue', 'dequeue')]
                check(sum(anchors)-2*own <= strict <= min(anchors) <= max(anchors) <= own, where, key)
                check(own <= min(x['before_'+stop], x['exact']), where, key)
                check(x['initial_'+stop] <= min(strict, x['initial']), where, key)
                check(x[key+'_50'] <= strict and x[key+'_plusbound'] <= strict, where, key)
                post = x[key+'_postreg']
                check(post <= min(anchors[1:]), where, key)
                check(max(0, post+strict-own) <= x[key+'_plusreg'] <= min(post, strict), where, key)
                for metric in ('conditional', 'initial_q', 'unlinked'):
                    check(x[metric+'_'+stop] <= x[metric], where, metric, stop)
    for g, arms in report['effects'].items():
        for arm, record in arms.items():
            for key in ('initial_read', 'exact_read', 'exact_use', 'conditional_read',
                        'exact_read_50', 'initial_q_read'):
                wins, losses, ties = (record.get(key+'_'+suffix, 0) for suffix in ('win', 'loss', 'same'))
                early, other = groups[g]['early'][key], groups[g][arm][key]
                check(wins+losses+ties == report['cases'][g] and wins-losses == early-other, g, arm, key)
                check(0 <= early-wins <= min(early, other) and early-wins <= ties, g, arm, key)
    for arm, m in report['median_ns'].items():
        check(0 <= m['bound_to_read'] <= m['dequeued_to_read'] <= m['admitted_to_read']
              <= m['prepare_to_read'] and 0 <= m['queued'] <= m['admitted_to_read'], arm)
        if arm != 'control':
            check(0 <= m['first_after_dequeue'] <= m['dequeued_to_read'] and
                  m['first_after_dequeue'] <= m['first_after_admission'] <= m['admitted_to_read'], arm)


def verify():
    outcome, expected, pairs = reconstruct()
    seal = json.loads((HERE/'seal419.json').read_bytes())
    report = json.loads((HERE/'results419.json').read_bytes())
    check(report['seal'] == seal and seal['arms'] == list(ARMS), 'seal')
    check(seal['blocks'] == 384 and seal['tasks'] == 3072 and outcome == seal['outcomes'], outcome)
    check(set(expected) == set(report['cases']), 'groups')
    for g, arms in expected.items():
        check(set(report['groups'][g]) == set(MODELS), g)
        for arm, metrics in arms.items():
            check(metrics['n'] == report['cases'][g], g, arm)
            for k, n in metrics.items():
                check(report['groups'][g][arm][k] == n, g, arm, k, n)
    for arm, metrics in pairs.items():
        for k, n in metrics.items():
            check(report['pairs'][arm][k] == n, arm, 'pairs', k, n)
    timing_invariants(report)
    print('419 outcomes', outcome)
    print(len(expected), 'design groups,', len(MODELS), 'methods, untimed counts and timing invariants OK')


if __name__ == '__main__':
    verify()
