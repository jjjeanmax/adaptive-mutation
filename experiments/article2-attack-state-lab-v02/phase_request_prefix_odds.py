"""Passive two-caller attribution based on *past*, confirmed operations.

The current outcome, caller, cadence, phase and ordinal are not features.
Neither guesses nor phase outputs are ever written into the history.
"""
from collections import Counter, defaultdict
from dataclasses import dataclass

from phase_request_anonymous import Anonymous, m


class Distribution:
    def __init__(self, sequences):
        table = defaultdict(Counter)
        for sequence in sequences:
            history = ()
            for op, status in sequence:
                m._index(op)
                m._check_status(status)
                for k in range(len(history)+1):
                    table[history[:k]][op] += 1
                history = ((op, status == 200),) + history[:7]
        if table[()].total() < 12:
            raise ValueError("insufficient training data")
        self.table = dict(table)

    def estimate(self, history, op):
        m._index(op)
        for k in range(min(8,len(history)), -1, -1):
            counts = self.table.get(history[:k])
            if counts and counts.total() >= 12:
                return counts[op]+1, counts.total()+len(m.OPS)
        raise ValueError("no prior")


@dataclass(frozen=True)
class Selection:
    all_lanes: int
    strict: int
    loose: int
    strict_lane: int | None
    loose_lane: int | None


def winner(pair, threshold):
    (a,b), (c,d) = pair
    if a*d > threshold*b*c:
        return 0
    if c*b > threshold*a*d:
        return 1
    return None


class PrefixOdds(Anonymous):
    """Issue only one initial estimate per threshold and never rewrite it."""
    def __init__(self, model, sources, size=2):
        super().__init__(model, size)
        if len(sources) != 2:
            raise ValueError("two source populations required")
        self.sources = tuple(sources)
        self.suffix = [()] * size

    def _commit(self):
        for lane in range(len(self.base)):
            for idx in zip(*(h[lane] for _, h in self.paths), strict=True):
                calls = {(self.block[i][1], self.block[i][2] == 200) for i in idx}
                self.suffix[lane] = ((next(iter(calls)),) + self.suffix[lane][:7]
                                     if len(calls) == 1 else ())
        super()._commit()

    def issue(self, verb, op):
        # The service log contains no current lane. Consider every free
        # candidate in every assignment path still possible at this instant.
        forecast = super().issue(verb, op)
        union = forecast.union()
        if len(self.base)==1 or 0 in forecast.masks:
            return Selection(union, union, union, None, None)
        supports = [[], []]
        for pending,history in self.paths:
            for lane,busy in enumerate(pending):
                if busy is not None:
                    continue
                suffix = self.suffix[lane]
                for i in history[lane]:
                    _, kind, status = self.block[i]
                    suffix = ((kind, status == 200),) + suffix[:7]
                supports[lane].append(suffix)
        def select(threshold):
            # Require agreement over the full Cartesian product, including
            # counterfactual pairings of histories on mutually exclusive paths.
            # Extreme ratios suffice because all denominators are positive.
            favored = set()
            for source in self.sources:
                probabilities = [[source.estimate(prefix, op) for prefix in set(options)]
                                 for options in supports]
                for left in probabilities[0]:
                    for right in probabilities[1]:
                        favored.add(winner((left,right),threshold))
                        if None in favored or len(favored)>1:
                            return None
            return next(iter(favored))
        strict, loose = select(19), select(1)
        return Selection(union,
                         union if strict is None else forecast.masks[strict],
                         union if loose is None else forecast.masks[loose],
                         strict, loose)
