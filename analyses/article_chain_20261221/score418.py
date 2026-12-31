"""Only after a seal. Independent recipient check by varying actual input values."""
from collections import Counter, defaultdict
from statistics import median
import sqlite3

from channel368 import require, digest

BUDGET = 250_000_000


def reference(db, record, flag, arms):
    values, field, cmd, later, received = record
    def at(idx):
        sample = tuple(v + int(i == idx) for i, v in enumerate(values))
        return db.execute(cmd, (*sample, flag)).fetchone()
    base = at(-1)
    require(received == ((base[:1],)*arms, (base[1:],)*arms, (base[1:],)*(arms*later)))
    trials = [at(i) for i in range(3)]
    pair = tuple(sum(1 << i for i in range(3) if trials[i][sl] != base[sl])
                 for sl in (slice(0, 1), slice(1, 3)))
    require(pair[0] in (1, 2, 4) and pair[1] in (3, 5, 6))
    return pair, 2 if pair[1] & field else 1


def scores(stamp, control, pair, expected):
    s, a, t, r, u, answer = stamp
    s0, a0, _, r0, u0, _ = control
    require(s <= a <= r <= u and s0 <= a0 <= r0 <= u0)
    if answer is None:
        return {'n': 1, 'unknown': 1}
    require(answer.phase_mask == 63 and answer.later == 3 and a <= t <= r)
    if answer.support is not None:
        for i in range(2):
            for m in range(3):
                bit = 1 << m
                values = [bool(v[i] & bit) for v in answer.support]
                require(bool(answer.necessary[i] & bit) == all(values))
                require(bool(answer.possible[i] & bit) == any(values))
    exact = int(answer.support == (pair,))
    correct = int(answer.outside == expected)
    out = dict(n=1, exact=exact, excluded=int(answer.support is not None and
                                             pair not in answer.support),
               correct=correct, unknown=int(answer.outside == 3),
               wrong=int(not (answer.outside & expected)),
               false_alarm=int(expected == 1 and answer.outside == 2),
               miss=int(expected == 2 and answer.outside == 1))
    for title, event, baseline in [('read', r, r0), ('use', u, u0)]:
        out['own_' + title] = int(a < t < min(event, s+BUDGET))
        for suffix, lag in [('', 0), ('_50us', 50000)]:
            v = t + lag
            own = a < t and v < min(event, s+BUDGET)
            first = own and v-s < baseline-s0
            second = own and v-a < baseline-a0
            strict = int(first and second)
            key = title + suffix
            out['begin_' + key] = int(first)
            out['accepted_' + key] = int(second)
            out['time_' + key] = strict
            out['exact_' + key] = strict * exact
            out['correct_' + key] = strict * correct
    return out


def evaluate(rows, results, seal):
    require(digest(rows) == seal['observations'] and digest(results) == seal['outcomes'])
    arms = seal['arms']
    db = sqlite3.connect(':memory:', cached_statements=0)
    summary = defaultdict(lambda: defaultdict(Counter))
    timings = defaultdict(lambda: defaultdict(lambda: defaultdict(list)))
    differing = defaultdict(dict)
    repeated = defaultdict(dict)
    registries = defaultdict(dict)
    duels = defaultdict(lambda: defaultdict(Counter))
    cases = Counter()
    try:
        for row, record in zip(rows, results, strict=True):
            block, kind, k, flag, changed, order, stamps = row
            values, field, cmd, later, received = record
            require(sorted(order) == sorted(stamps) == sorted(arms))
            pair, expected = reference(db, record, flag, len(arms))
            cold = 'cold' if k == 0 else 'warm'
            groups = ['all', cold, 'equal' if len(set(values)) == 1 else 'different',
                      'stable' if kind < 2 else 'variable', 'extra' if expected == 2 else 'permitted',
                      'changed' if changed else 'unchanged', 'later' if later else 'final']
            cases.update(groups)
            table = {}
            for arm, stamp in stamps.items():
                m = scores(stamp, stamps['control'], pair, expected)
                table[arm] = m
                for group in groups:
                    summary[group][arm].update(m)
                s, a, t, r, u, answer = stamp
                tm = timings[cold][arm]
                tm['read_s'].append(r-s)
                tm['use_s'].append(u-s)
                tm['read_a'].append(r-a)
                tm['use_a'].append(u-a)
                if t is not None:
                    tm['issue_s'].append(t-s)
                    tm['issue_a'].append(t-a)
            for x, y in (('joint', 'direct'), ('blind', 'direct_blind')):
                for group in ('all', cold):
                    for key in ('exact', 'correct', 'exact_read', 'exact_use',
                                'correct_read', 'correct_use'):
                        d = int(table[x][key]) - int(table[y][key])
                        duels[group][x][key + ('_win' if d > 0 else '_loss' if d < 0 else '_tie')] += 1
            by_field = differing[block, kind//2, flag, changed, later, field, values]
            by_later = repeated[block, cmd, flag, changed, field, values]
            require(expected not in by_field and later not in by_later)
            reg = registries[cmd, flag, changed, later]
            require(field not in reg)
            reg[field] = (pair, expected)
            by_field[expected] = pair[0], table
            by_later[later] = (pair, expected, {arm: stamps[arm][-1] for arm in arms})
    finally:
        db.close()
    require(len(differing) * 2 == len(repeated) * 2 == len(rows) == seal['blocks'])
    require(len(registries) * 2 == len(rows))
    for reg in registries.values():
        ((pair, a), (other, b)) = reg.values()
        require(pair == other and {a, b} == {1, 2})
    for both in repeated.values():
        require(both[0] == both[1])
    matches = defaultdict(Counter)
    for both in differing.values():
        require(both[1][0] == both[2][0])
        for arm in arms[1:]:
            for key in ('exact', 'correct', 'exact_read', 'correct_read', 'exact_use', 'correct_use'):
                matches[arm][key] += int(all(both[v][1][arm][key] for v in (1, 2)))
    times = {g: {a: {k: median(v) for k, v in metrics.items()}
                 for a, metrics in group.items()} for g, group in timings.items()}
    return dict(seal=seal, cases=cases, pairs=len(differing), registry_pairs=len(registries),
                later_pairs=len(repeated), later_singletons=0, phase_singletons=0,
                median_ns=times, matched=matches, comparisons=duels, scores=summary)
