"""A posteriori maxima for one output at a time on the registered projection.

Only aggregate nonnegative integer counts are needed. No inference path.
"""
from collections import Counter

PHASES = ('q0', 'q1', 'q2', 'q3', 'q4', 'q5')


def maximum(groups, target):
    """Maximise correct singleton target under all five other exclusion budgets.

    This is exact for deterministic functions of the supplied finite key when
    every other input can emit the full set. Timeliness is relaxed. The six
    different optimum rules cannot in general be used together.
    """
    if target not in PHASES or not groups:
        raise ValueError('unknown target or missing groups')
    others = [q for q in PHASES if q != target]
    totals = Counter()
    cells = Counter()
    for c in groups.values():
        if not c or set(c) - set(PHASES) or any(type(n) is not int or n < 0 for n in c.values()):
            raise ValueError('expected q0..q5 counts')
        totals.update(c)
        if c.get(target, 0):
            cells[(c[target], tuple(c.get(q, 0) for q in others))] += 1
    if not all(totals[q] for q in PHASES):
        raise ValueError('all categories required')
    caps = tuple(totals[q] // 20 for q in others)
    states = {(0,) * len(others): 0}
    for (reward, costs), multiplicity in cells.items():
        prev = states
        states = {}
        for used, old in prev.items():
            room = min([(b - a) // c for b, a, c in zip(caps, used, costs) if c] + [multiplicity])
            for take in range(room + 1):
                key = tuple(a + take * c for a, c in zip(used, costs))
                states[key] = max(states.get(key, 0), old + reward * take)
    return max(states.values())


def certificate(groups, q, weights, expected):
    """Check a direct upper bound for any rule, including expected counts."""
    if q not in PHASES or q in weights or set(weights) - set(PHASES) or any(
            type(w) is not int or w < 0 for w in weights.values()):
        raise ValueError('invalid weights')
    # Positive residuals are free. Every other correct target costs
    # exclusions from the other categories, with nonnegative weights.
    delta = sum(max(0, c.get(q, 0) - sum(w * c.get(o, 0) for o, w in weights.items()))
                for c in groups.values())
    cost = sum(w * sum(c.get(o, 0) for c in groups.values()) for o, w in weights.items())
    if 20 * delta + cost != 20 * expected:
        raise ValueError('incorrect bound')
    return delta, cost // 20


def joint(groups, weights, picks):
    """Prove a common upper bound and exhibit a single matching rule.

    All coefficients are doubled to keep the arithmetic integral.
    Only cell sizes are used for this *retrospective* exercise.
    """
    hist = Counter(tuple(c[q] for q in PHASES) for c in groups.values())
    totals = [sum(c[q] for c in groups.values()) for q in PHASES]
    if len(weights) != 6 or any(type(w) is not int or w < 0 for w in weights):
        raise ValueError('bad multipliers')
    cap = [n // 20 for n in totals]
    upper = sum(w * b for w, b in zip(weights, cap))
    for cell, count in hist.items():
        cost = sum(w * n for w, n in zip(weights, cell))
        residual = max([0] + [(2 + w) * n - cost for w, n in zip(weights, cell)])
        upper += count * residual
    successes, exclusions = [0] * 6, [0] * 6
    for cell, label, count in picks:
        if label not in PHASES or type(count) is not int or not 0 <= count <= hist[cell]:
            raise ValueError('impossible group allocation')
        hist[cell] -= count
        for i, n in enumerate(cell):
            if PHASES[i] == label:
                successes[i] += n * count
            else:
                exclusions[i] += n * count
    if 2 * sum(successes) != upper or any(e > b for e, b in zip(exclusions, cap)):
        raise ValueError('lower and upper bounds do not certify optimality')
    return sum(successes), successes, exclusions


def joint_checks(pre, after):
    early = joint(pre, [0, 6, 6, 6, 6, 6], [
        ((30, 2, 2, 2, 2, 2), 'q0', 6),
    ])
    late = joint(after, [2, 2, 2, 2, 7, 7], [
        ((10, 0, 0, 0, 0, 0), 'q0', 15),
        ((0, 0, 4, 0, 0, 0), 'q2', 15),
        ((4, 2, 0, 2, 0, 0), 'q0', 6),
        ((14, 0, 0, 0, 2, 2), 'q0', 6),
        ((2, 0, 2, 0, 0, 0), 'q0', 6),
        ((2, 0, 2, 0, 0, 0), 'q2', 15),
    ])
    return early, late


if __name__ == '__main__':
    from bound64 import examine, audit64
    pre, after = examine(audit64.replay('full'))
    print('Joint (maximum, hits, exclusions) before and after', joint_checks(pre, after))
    weights = dict(q0=dict(q1=2, q2=1, q4=7), q1=dict(q3=1),
                   q2=dict(q0=1, q1=1), q3=dict(q1=1),
                   q4=dict(q5=1), q5=dict(q4=1))
    for phase in PHASES:
        best = maximum(after, phase)
        early = maximum(pre, phase)
        certificate(pre, phase, {'q1': 15} if phase == 'q0' else
                    {'q2' if phase == 'q1' else 'q1': 1}, early)
        check = certificate(after, phase, weights[phase], best)
        print(phase, 'early', early, 'after', best, 'residual and budget', check)
