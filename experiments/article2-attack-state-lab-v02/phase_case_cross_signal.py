"""Cross-signal incident corroboration, passive, no mapping to a task phase."""
from collections import Counter
from typing import NamedTuple

from phase_case_resolution import BOTH, Vote, vote


class Detail(NamedTuple):
    answer: Vote
    counts: tuple
    fields: tuple
    status: str


def tokens(rows):
    """Deduplicate repeated evidence and ignore the attached raw object."""
    return frozenset((i, value) for (_, main), extra, _ in rows
                     for i, value in enumerate(main + extra) if value)


def choose(base, population, candidates):
    """Never use the direction of a decision to select a preferred feature."""
    eligible = [(field, hits, n) for field, hits, n in candidates
                if 2 <= n and 4 * n <= population]
    if not eligible:
        return Detail(base, (), (), "none")
    n = max(k for _, _, k in eligible)
    same_size = [(field, h) for field, h, k in eligible if k == n]
    votes = {h for _, h in same_size}
    if len(votes) != 1:
        return Detail(base, (), (), "tie")
    h, = votes
    fields = tuple(sorted({field for field, _ in same_size}))
    direct = vote(h, n)
    num = h * base.total + 8 * base.hits
    den = (n + 8) * base.total
    # Exactly half cannot qualify as a strict preference.
    both = 2 if 2 * num > den else 1 if 2 * num < den else BOTH
    stable = direct.stable if direct.stable == both else BOTH
    answer = Vote(num, den, direct.plain, stable)
    return Detail(answer, (h, n), fields, "used")


class CrossSignal:
    """One clock. The caller supplies reference resolutions exactly once."""
    def __init__(self):
        self._counts = Counter()
        self._links = {}
        self._last = -1
        self._query = -1

    def receive(self, at, org, signal, rows, positive):
        if (type(at) is not int or at < 0 or at < max(self._last, self._query)
                or type(positive) is not bool or not signal or not rows):
            raise ValueError("invalid review or time order")
        attrs = tokens(rows)
        self._last = at
        for scope in ((org,), (org, signal)):
            self._counts[scope] += 1
            for attr in attrs:
                cell = self._links.setdefault((scope, attr), [0, 0])
                cell[0] += positive
                cell[1] += 1

    def observe(self, at, org, signal, rows, local, *, complete):
        if type(at) is not int or at <= self._last or at < self._query or not signal:
            raise ValueError("receipt is not strictly earlier")
        self._query = at
        if complete is not True or not rows:
            return Detail(local, (), (), "incomplete")
        seen = self._counts[org,] - self._counts[org, signal]
        options = []
        for attr in tokens(rows):
            pos, total = self._links.get(((org,), attr), (0, 0))
            same, here = self._links.get(((org, signal), attr), (0, 0))
            options.append((attr[0], pos - same, total - here))
        return choose(local, seen, options)
