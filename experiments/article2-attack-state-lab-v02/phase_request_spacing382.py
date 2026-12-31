"""Query historical differences resilient to a burst of four erasures.

The 32 positions are indexed by completion rank, not by wall time.
As in 382, primary histories are exact and the caller binds the observation
to the correct scope and cut. This does not authenticate that observation.
"""
from phase_request_difference382 import Question, DEPTH


def separated(differences):
    """Find a circular packing, fixing the first point and minimizing the last."""
    if (type(differences) is not tuple or
            any(type(x) is not int or not 1 <= x <= DEPTH for x in differences)
            or tuple(sorted(set(differences))) != differences):
        raise ValueError('distinct ascending offsets required')
    for start, first in enumerate(differences):
        result = [first]
        for x in differences[start+1:]:
            if x-first > DEPTH-4:
                break
            if x-result[-1] >= 4:
                result.append(x)
                if len(result) == 4:
                    return tuple(result)
    return ()


class SpacedQuestion(Question):
    """Comparison budgets are independent of the operation being scored."""

    __slots__ = ()

    def __init__(self, histories, *, complete, control=None):
        super().__init__(histories,complete=complete)
        if control not in (None, 'latest4', 'all', 'latest3'):
            raise ValueError('unknown design')
        if not self._complete:
            return
        a, b = histories
        differences = tuple(i for i in range(1,len(a)+1) if a[-i]!=b[-i])
        if control == 'all':
            chosen = differences
        elif control == 'latest3':
            chosen = differences[:3]
        elif control == 'latest4':
            chosen = differences[:4]
        else:
            chosen = separated(differences) or differences[:4]
        self._offsets = chosen
        self._candidates = tuple(tuple(h[-i] for i in chosen) for h in histories)

    def remaining(self):
        """Minimum number of surviving differences over all burst rotations."""
        values = self.offsets
        if not values:
            return 0
        # A nonempty worst burst can be slid to start at a chosen point.
        return len(values) - max(sum((v-u) % DEPTH < 4 for v in values) for u in values)
