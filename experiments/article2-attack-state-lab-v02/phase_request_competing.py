"""Passive inference from unordered, concurrent service histories.

One instance per fitted table. No incident or process identifiers and no
current reply. Independent estimates alone cannot authorize an intervention.
"""
from functools import lru_cache

from phase_request_handler_history import WIDTH, UNKNOWN, COUNT
from phase_request_return_rank import supported
from phase_request_two_lines import ALL, SCALE, apply, merge, tree, winner

EMPTY = (-2,)*WIDTH
ABSTAIN = ALL, 0
TREES = 24


def canonical(options):
    """Deduplicate indistinguishable histories before dividing sample mass."""
    result = set()
    for pair in options:
        if len(pair) != 2:
            raise ValueError('two concurrent tasks required')
        active = []
        for x in pair:
            if x is None:
                continue
            if len(x) != WIDTH or any(type(v) is not int or v < -1 for v in x):
                raise ValueError('invalid history')
            active.append(tuple(x))
        if not active:
            return ()
        if len(active) == 1:
            active.append(EMPTY)
        result.add(tuple(sorted(active)))
    return tuple(sorted(result))


def inputs(pair, joint):
    if joint:
        return (pair[0]+pair[1],)
    return tuple(x for x in pair if x != EMPTY)


class CompetingPhase:
    def __init__(self, tables, joint):
        if type(joint) is not bool or len(tables) != TREES:
            raise ValueError('invalid forest')
        forest = tuple(tree(t,6,WIDTH*(1+joint)) for t in tables)

        @lru_cache(maxsize=16384)
        def totals(x):
            return tuple(map(sum,zip(*(t(x) for t in forest))))

        @lru_cache(maxsize=16384)
        def predict(pair):
            rows = inputs(pair,joint)
            denom = len(rows)*TREES
            probs = [sum(col)//denom for col in zip(*(totals(x) for x in rows))]
            return winner(probs)

        self._predict = predict

    def evidence(self, options, kind):
        if type(kind) is not int or not 0 <= kind < COUNT:
            raise ValueError('invalid handler')
        pairs = canonical(options)
        if not pairs:
            return ABSTAIN
        for pair in pairs:
            for x in pair:
                if x == EMPTY:
                    continue
                flags = x[WIDTH-5*COUNT:WIDTH-4*COUNT]
                if flags != tuple(int(i==kind) for i in range(COUNT)):
                    raise ValueError('inconsistent handler')
                if kind == UNKNOWN and not supported(x):
                    return ABSTAIN
        return merge(self._predict(pair) for pair in pairs)

    def estimate(self, options, kind, threshold=81):
        return apply(self.evidence(options,kind),threshold)
