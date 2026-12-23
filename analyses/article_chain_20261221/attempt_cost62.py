"""Paired accounting, not an estimate of field risk. Only uses sealed archives."""
from collections import Counter
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / 'attempt62'))
from audit62 import replay, check


def status(answer):
    if answer['timely']:
        return 'correct'
    if answer['excluded']:
        check(len(answer['answer']) == 1)
        return 'wrong'
    check(len(answer['answer']) > 1)
    return 'uncertain'


def compare(rows):
    counts = Counter()
    for r in rows:
        left, right = (r['judged'][k] for k in ('direct', 'combined'))
        condition = 'regular' if r['truth'] == 'q0' else 'mismatch'
        for p in (left, right):
            if p['excluded']:
                check((p['answer'] == ['q0']) == (condition == 'mismatch'))
        counts[condition, status(left), status(right)] += 1
    return counts


if __name__ == '__main__':
    rows = replay('full')
    counts = compare(rows)
    states = ('correct', 'wrong', 'uncertain')
    for role, expected in (
        ('regular', ((1213, 0, 163), (0, 157, 79), (76, 0, 226))),
        ('mismatch', ((1187, 0, 157), (0, 163, 81), (84, 0, 254))),
    ):
        matrix = tuple(tuple(counts[role, a, b] for b in states) for a in states)
        check(matrix == expected)
        check(sum(map(sum, matrix)) == sum((r['truth'] == 'q0') == (role == 'regular')
                                            for r in rows))
        extra_uncertain = sum(r[2] for r in matrix) - sum(matrix[2])
        avoided_errors = sum(matrix[1]) - sum(r[1] for r in matrix)
        print(role, matrix, 'extra uncertain', extra_uncertain, 'avoided errors', avoided_errors)
    check(sum(counts.values()) == 3840)
