"""An optional tie breaker based on fixed, anonymous client grammars.

No correctness claim outside the support of the two training programs.
In particular, a new but legitimate operation may violate both grammars.
"""
from phase_line_completion413 import Profile


class History:
    """Marginal over possible last symbols for each still feasible graph."""

    def __init__(self, graphs):
        self.possible = {g: None for g in graphs}
        if not self.possible or not all(self.possible):
            raise ValueError('nonempty transition graphs required')

    @staticmethod
    def _accepts(graph, prior, op):
        return prior is None or any((prev, ok, op) in graph for prev, ok in prior)

    def supports(self, op):
        return any(self._accepts(g, prior, op) for g, prior in self.possible.items())

    def update(self, options):
        if not options:
            raise ValueError('empty completion')
        nxt = {}
        for graph, prior in self.possible.items():
            allowed = {(op, ok) for op, code in options
                       if self._accepts(graph, prior, op)
                       for ok in ((True, False) if code is None else (code == 200,))}
            if allowed:
                nxt[graph] = allowed
        self.possible = nxt


class Tracker(Profile):
    """Observe exactly the completed symbols supplied by 413, before guessing."""

    def __init__(self, graphs):
        super().__init__()
        self.fixed = History(graphs)
        self.pooled = History((frozenset().union(*graphs),))

    def finish(self, options):
        self.fixed.update(options)
        self.pooled.update(options)
        return super().finish(options)


def choose(joint, op, histories):
    if not all(joint) or not all(h.possible for h in histories):
        return joint
    x, y = (h.supports(op) for h in histories)
    if x == y:
        return joint
    return (joint[0], 0) if x else (0, joint[1])


def variants(joint, local, op, trackers):
    fixed = choose(joint, op, [p.fixed for p in trackers])
    pooled = choose(joint, op, [p.pooled for p in trackers])
    agree = fixed if fixed == local else joint
    protect = joint if (joint[0] | joint[1]) & 1 and not (fixed[0] | fixed[1]) & 1 else fixed
    return fixed, pooled, agree, protect
