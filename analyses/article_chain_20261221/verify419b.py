"""Rebuild 419B outcomes and untimed counts, then check recorded timing totals.

The only execution here is the fixed SQL fixture on a separate in-memory
connection. There is no replay of the measured service or wall clock.
"""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture419b import scenario
from verify419 import check, paths, untimed

ARMS = ('control', 'model', 'fast', 'direct', 'table', 'lost')
MODELS = ARMS[1:]
COMPARISONS = {'fast': 'model', 'table': 'direct'}
REVISIONS = tuple('rev'+str(i) for i in range(6))
QUEUES = ('idle', 'busy', 'uncertain')


def reconstruct():
    actual, coverage = [], set()
    counts = defaultdict(lambda: defaultdict(Counter))
    pairs = defaultdict(Counter)
    previous = None
    db = sqlite3.connect(':memory:')
    try:
        for gen, block, rev, kind, values, field, cmd, targets, cases, order in scenario(48):
            check(gen == len(actual) and sorted(order) == sorted(ARMS), gen)
            check(rev == gen % 6 and len(cases) == 8, gen, rev)
            check(set(cases) == set(product((0, 1), (1, 62), (False, True))), gen)
            check(len(targets) == 2 and len(set(targets)) == 2, gen)
            check(field in (1, 2, 4) and field & (targets[0] ^ targets[1]), gen)
            coverage.add((block, kind, rev))
            if rev:
                check(previous == (block, kind, values, cmd, targets,
                                   field ^ targets[0] ^ targets[1]), gen, 'renewal')
            previous = block, kind, values, cmd, targets, field
            # Symbolic cancellation in the restricted grammar used in 419.
            columns = paths(cmd)
            rows = tuple((1 << x, (1 << y) | (1 << z)) for x, y, z in columns)
            check(all(second in targets for _, second in rows), gen)
            check((rows[0] == rows[1]) == (kind < 2), gen)
            stage = 'install' if rev in (0, 4) else 'reuse'
            receipts = []
            matched = defaultdict(dict)
            for i, (flag, context, hidden) in enumerate(cases):
                out = tuple(values[j] for j in columns[flag])
                check(db.execute(cmd, (*values, flag)).fetchone() == out, gen, i)
                receipts.append(out)
                truth = rows[flag]
                phase = 'q0' if context == 1 else ('q3', 'q5')[targets.index(truth[1])]
                signal = 'hidden' if hidden else 'visible'
                groups = ['all', phase, signal, 'fixed' if rows[0] == rows[1] else 'variable',
                          'first' if not i else 'repeat', REVISIONS[rev], stage, stage+'_'+signal]
                if stage == 'install':
                    groups.append('first_install' if rev == 0 else 'replace')
                for arm in MODELS:
                    source = None if arm == 'lost' else (rows, field)
                    entry = untimed(source, truth, field, targets, flag, hidden, context, False)
                    for g in groups:
                        counts[g][arm].update(entry)
                    matched[arm, flag, hidden][context] = entry
            for (arm, _, _), contexts in matched.items():
                check(set(contexts) == {1, 62}, gen, arm)
                for key in ('n', 'conditional', 'unlinked'):
                    pairs[arm][key] += int(all(x[key] for x in contexts.values()))
            actual.append((values, cmd, dict.fromkeys(order, receipts)))
    finally:
        db.close()
    check(coverage == set(product(range(48), range(4), range(6))), 'incomplete design')
    encoded = json.dumps(actual, sort_keys=True, separators=(',', ':')).encode()
    return sha256(encoded).hexdigest(), counts, pairs


def design_splits():
    partitions = [('first', 'repeat'), ('fixed', 'variable'), ('hidden', 'visible'),
                  ('q0', 'q3', 'q5'), ('install', 'reuse'), REVISIONS]
    splits = [('all', parts) for parts in partitions]
    splits.extend([('install', ('first_install', 'replace')), ('first_install', ('rev0',)),
                   ('replace', ('rev4',)), ('reuse', ('rev1', 'rev2', 'rev3', 'rev5'))])
    for name in ('install', 'reuse'):
        splits.append((name, (name+'_visible', name+'_hidden')))
    for label in ('visible', 'hidden'):
        splits.append((label, ('install_'+label, 'reuse_'+label)))
    return splits


def timing_invariants(report):
    groups = report['groups']
    splits = design_splits() + [('all', QUEUES)]
    for arm in MODELS:
        for whole, parts in splits:
            for key, n in groups[whole][arm].items():
                total = sum(groups.get(g, {}).get(arm, {}).get(key, 0) for g in parts)
                check(n == total, 'partition', whole, parts, arm, key, n, total)
        busy = groups.get('busy', {}).get(arm, {})
        for key, n in groups.get('both_busy', {}).get(arm, {}).items():
            check(n <= busy.get(key, 0), arm, 'both_busy', key)
        pair = report['pairs'][arm]
        check(pair['conditional_read'] <= pair['conditional_use'] <= pair['conditional'], arm)
        for key, n in pair.items():
            positive = groups['q0'][arm][key]
            negative = groups['q3'][arm][key] + groups['q5'][arm][key]
            check(type(n) is int and max(0, positive + negative - pair['n']) <= n
                  <= min(positive, negative), arm, key)
    for name, arms in groups.items():
        for arm, x in arms.items():
            where = (name, arm)
            check(arm in MODELS and x.keys() == groups['all'][arm].keys(), where)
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
                cumulative = 'cumulative_'+stop
                initial = 'cumulative_initial_'+stop
                check(x[cumulative] <= strict and x[initial] <= x['initial_'+stop], where, stop)
                check(x[cumulative+'_50'] <= min(x[key+'_50'], x[cumulative]), where, stop)
                check(x[initial+'_50'] <= x[initial], where, stop)
                for lag in ('', '_50'):
                    check(x[initial+lag] <= x[cumulative+lag], where, stop, lag)
                    if name in ('first_install', 'rev0'):
                        check(x[cumulative+lag] == x[key+lag], where, stop, lag)
                if name in ('first_install', 'rev0'):
                    check(x[initial] == x['initial_'+stop], where, stop)
    check(set(report['median_ns']) == set(ARMS), 'medians')
    for arm, m in report['median_ns'].items():
        check(all(value >= 0 for value in m.values()), arm, 'negative median')
        check(max(m[r+'_prepare'] for r in REVISIONS) <= m['total_six_registrations'], arm)
        check(0 <= m['bound_to_read'] <= m['dequeued_to_read'] <= m['admitted_to_read']
              <= m['prepare_to_read'] and 0 <= m['queued'] <= m['admitted_to_read'], arm)
        if arm != 'control':
            check(0 <= m['first_after_dequeue'] <= m['dequeued_to_read'] and
                  m['first_after_dequeue'] <= m['first_after_admission'] <= m['admitted_to_read'], arm)


def compare_effects(report):
    effects = report['effects']
    check(effects.keys() == report['cases'].keys(), 'comparison groups')
    for g, arms in effects.items():
        check(g in report['cases'] and arms.keys() == COMPARISONS.keys(), g)
        for arm, baseline in COMPARISONS.items():
            record = arms[arm]
            left = report['groups'][g][arm]
            right = report['groups'][g][baseline]
            metrics = set()
            for name, n in record.items():
                key, _, tag = name.rpartition('_')
                check(key in left and tag in ('win', 'loss', 'same'), g, arm, name)
                check(type(n) is int and n >= 0, g, arm, name)
                metrics.add(key)
            expected = {key for key in left if key.startswith(('cumulative_', 'exact_', 'conditional_'))}
            check(metrics == expected | {'initial_read', 'initial_use'}, g, arm)
            for key in metrics:
                wins, losses, ties = (record.get(key+'_'+s, 0) for s in ('win', 'loss', 'same'))
                check(wins+losses+ties == report['cases'][g], g, arm, key)
                both = left[key]-wins
                check(0 <= both == right[key]-losses <= ties, g, arm, key)
    for arm in COMPARISONS:
        for whole, parts in design_splits():
            total = Counter()
            for name in parts:
                total.update(effects[name][arm])
            check(total == Counter(effects[whole][arm]), arm, whole, parts, 'paired totals')


def verify():
    outcome, expected, pairs = reconstruct()
    seal = json.loads((HERE/'seal419b.json').read_bytes())
    report = json.loads((HERE/'results419b.json').read_bytes())
    check(report['seal'] == seal and seal['arms'] == list(ARMS), 'seal')
    check(seal['blocks'] == 1152 and seal['tasks'] == 9216 and outcome == seal['outcomes'], outcome)
    check(set(expected) == set(report['cases']), 'groups')
    check(set(report['groups']) - set(expected) <= {*QUEUES, 'both_busy'}, 'unexpected groups')
    for g, arms in expected.items():
        check(set(report['groups'][g]) == set(MODELS), g)
        for arm, metrics in arms.items():
            check(metrics['n'] == report['cases'][g], g, arm)
            for k, n in metrics.items():
                check(report['groups'][g][arm][k] == n, g, arm, k, n)
    check(set(report['pairs']) == set(MODELS), 'pairs')
    for arm, metrics in pairs.items():
        for k, n in metrics.items():
            check(report['pairs'][arm][k] == n, arm, 'pairs', k, n)
    timing_invariants(report)
    compare_effects(report)
    print('419B outcomes', outcome)
    print(len(expected), 'design groups,', len(MODELS), 'methods, untimed counts and timing invariants OK')


if __name__ == '__main__':
    verify()
