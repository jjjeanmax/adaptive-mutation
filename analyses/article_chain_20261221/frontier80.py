"""Exact retrospective bounds for deterministic answers on a fixed projection.

An observation cell can report q0, its mechanism's phase, or both. The last
answer neither earns a correct singleton nor excludes a true phase. All
deadlines are relaxed. The resulting ceilings do not measure predictive skill.
"""
from itertools import product


PHASES = ('q0', 'q1', 'q2', 'q3', 'q4', 'q5')


def frontier(counts: dict[tuple[str, bool, str], tuple[int, int]]) -> dict:
    """Optimise one common rule, using integer counts throughout.

    max_q0_given_others is null when even q1..q5 cannot jointly reach 80%
    within the exclusion caps. Otherwise compare this maximum to required[q0].
    This feasibility calculation is separate from maximising total hits.
    """
    groups = {q: [] for q in PHASES[1:]}
    totals = dict.fromkeys(PHASES, 0)
    if not isinstance(counts, dict):
        raise ValueError('expected grouped counts')
    for key, cell in counts.items():
        if (not isinstance(key, tuple) or len(key) != 3 or key[0] not in groups
                or type(key[1]) is not bool or key[2] not in ('ordered', 'linked')):
            raise ValueError('expected (q1..q5, destination match, ordered/linked)')
        if (not isinstance(cell, tuple) or len(cell) != 2
                or any(type(n) is not int or n < 0 for n in cell)):
            raise ValueError('expected nonnegative integer counts (q0, q)')
        q = key[0]
        groups[q].append(cell)
        totals['q0'] += cell[0]
        totals[q] += cell[1]
    if not all(totals.values()):
        raise ValueError('all six phases require positive denominators')
    caps = {q: n // 20 for q, n in totals.items()}
    required = {q: (4 * n + 4) // 5 for q, n in totals.items()}

    # Each nonzero phase occurs in just one mechanism. Enumerate at most
    # 3**4 assignments there, enforcing its own exclusion cap immediately.
    # Only the q0 exclusion budget is shared between mechanisms.
    best = {0: 0}
    qualified = {0: 0}
    for q, cells in groups.items():
        next_best, next_qualified = {}, {}
        for answers in product(('both', 'q0', q), repeat=len(cells)):
            hits0 = hitsq = lost0 = lostq = 0
            for answer, (ordinary, other) in zip(answers, cells):
                if answer == 'q0':
                    hits0 += ordinary
                    lostq += other
                elif answer == q:
                    hitsq += other
                    lost0 += ordinary
            if lostq > caps[q] or lost0 > caps['q0']:
                continue
            for used, score in best.items():
                cost = used + lost0
                if cost <= caps['q0']:
                    next_best[cost] = max(next_best.get(cost, 0), score + hits0 + hitsq)
            if hitsq >= required[q]:
                for used, score in qualified.items():
                    cost = used + lost0
                    if cost <= caps['q0']:
                        next_qualified[cost] = max(next_qualified.get(cost, 0), score + hits0)
        best, qualified = next_best, next_qualified

    max_q0 = max(qualified.values(), default=None)
    return {
        'total': sum(totals.values()),
        'totals': totals,
        'caps': caps,
        'required': required,
        'max_correct': max(best.values()),
        'unconstrained': sum(max(cell) for cell in counts.values()),
        'max_q0_given_others': max_q0,
        'feasible_80_5': max_q0 is not None and max_q0 >= required['q0'],
    }
