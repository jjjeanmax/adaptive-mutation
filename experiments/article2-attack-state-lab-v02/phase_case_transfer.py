"""First-observation evidence for a new organization, never a phase label.

Fit on one adjudication per case. Provide a complete first timestamp batch
or declare the loss of detector/title. All masks here describe *cases*.
No session, task, action or intervention may be inferred from these labels.
"""
from collections import defaultdict
from fractions import Fraction
from types import MappingProxyType
from typing import NamedTuple

from phase_case_context import BOTH, verdict


class Estimate(NamedTuple):
    pooled: Fraction
    balanced: Fraction
    sources: int
    robust: int


def strict(p):
    return verdict(p.numerator, p.denominator)


def combine(counts):
    """Average of within-organization proportions, with exact deletion bounds."""
    shares = []
    hits = total = 0
    for a, n in counts:
        if type(a) is not int or type(n) is not int or not 0 <= a <= n or not n:
            raise ValueError('invalid case counts')
        hits += a
        total += n
        shares.append(Fraction(a, n))
    if not shares:
        raise ValueError('empty training group')
    size = len(shares)
    mass = sum(shares)
    verdicts = BOTH
    if size >= 2:
        # Removing the largest share minimizes the average and conversely.
        verdicts = (strict(mass / size) | strict((mass - max(shares)) / (size - 1))
                    | strict((mass - min(shares)) / (size - 1)))
    return Estimate(Fraction(hits, total), mass / size, size, verdicts)


def project(rows, *, reduced):
    if (type(reduced) is not bool or not isinstance(rows, (tuple, list, set, frozenset))
            or not rows or any(type(r) is not tuple or len(r) != 6
                               or not all(type(v) is str for v in r) for r in rows)):
        raise ValueError('need a complete batch of six-field signals')
    if reduced:
        return tuple(sorted({r[:1] + r[3:] for r in rows}))
    return tuple(sorted(set(rows)))


class Reference:
    """A read-only lookup after fitting. No observed test outcomes are stored."""

    def __init__(self, examples):
        full, reduced, overall = (defaultdict(lambda: defaultdict(lambda: [0, 0]))
                                  for _ in range(3))
        for org, rows, positive in examples:
            if type(org) is not int or org < 0 or type(positive) is not bool:
                raise ValueError('need one resolved example')
            for table, key in ((overall, ()), (full, project(rows, reduced=False)),
                               (reduced, project(rows, reduced=True))):
                cell = table[key][org]
                cell[0] += int(positive)
                cell[1] += 1
        self.overall = combine(overall[()].values())
        self.tables = tuple(MappingProxyType({k: combine(v.values()) for k, v in table.items()})
                            for table in (full, reduced))

    def estimate(self, rows, *, reduced):
        key = project(rows, reduced=reduced)
        found = self.tables[int(reduced)].get(key)
        if found is not None:
            return found
        return Estimate(self.overall.pooled, self.overall.balanced, 0, BOTH)

    def evaluate(self, rows, *, reduced=False, complete=True):
        """Binary case masks, in the order pooled, balanced, robust, supported.

        Missing/inconsistent input yields both possibilities. An unseen, valid
        description has global fallback rates but no local support.
        """
        if complete is not True:
            return (BOTH,) * 4
        try:
            e = self.estimate(rows, reduced=reduced)
        except ValueError:
            return (BOTH,) * 4
        return (strict(e.pooled), strict(e.balanced), e.robust,
                strict(e.pooled) if e.sources >= 2 else BOTH)
