"""Passive two-line ordering evidence from training prefixes.

No controller operation. The score selects a phase hypothesis for each
already addressed lane, it must never change ownership or reorder work.
"""
from collections import Counter
from types import MappingProxyType

from phase_coissue446 import candidates
from phase_prepared440 import OPS
from phase_request_graph402 import _check_op

POLICIES = ("backoff", "batch", "weighted", "strong", "conflict",
            "late", "early_unknown", "all_unknown")


def key(history):
    return tuple(op for (op, _), _ in history)


class PairEvidence:
    def __init__(self, examples):
        freq = Counter()
        for history, op in examples:
            if type(history) is not tuple or len(history) > 3:
                raise ValueError("invalid training history")
            _check_op(op)
            for x in history:
                if x is not None:
                    _check_op(x)
            if None not in history:
                freq[history, op] += 1
        self.freq = MappingProxyType(dict(freq))

    def ratio(self, u, v, a, b):
        f = self.freq
        return ((1 + f.get((u,a),0)) * (1 + f.get((v,b),0)),
                (1 + f.get((u,b),0)) * (1 + f.get((v,a),0)))

    def direction(self, histories, a, b):
        _check_op(a)
        _check_op(b)
        if not histories:
            raise ValueError("need a possible prefix")
        winner, strong = 0, True
        for u,v in histories:
            x,y = self.ratio(u,v,a,b)
            s = (x > y) - (x < y)
            if s == 0 or winner and s != winner:
                return 0, False
            strong = strong and max(x,y) >= 19 * min(x,y)
            winner = s
        return winner, strong

    def missing(self, histories, observed, b_masks, forecasts):
        # Assume this command belongs to j. The absent partner, if any,
        # may be any trained continuation on 1-j. No phase/role is tested.
        result = []
        for j in (0,1):
            possible = set()
            for h in histories:
                nxt = {x for x in OPS if (h[1-j], x) in self.freq}
                possible.update(nxt or OPS)
            if not possible:
                raise ValueError("missing histories")
            mask = 0
            for other in possible:
                a,b = (observed,other) if j == 0 else (other,observed)
                winner, _ = self.direction(histories,a,b)
                current = b_masks[observed][j]
                alternate = b_masks[other][j]
                # a,b are indexed by lane in the unpermuted orientation.
                mask |= (current if winner > 0 else alternate if winner < 0
                         else current if current == alternate else forecasts[j])
            result.append(mask)
        return tuple(result)


class Admission:
    """One already free two-lane prefix. Immutable for the life of both requests."""
    def __init__(self, model, answer, states):
        if not states or any(s[2] is not None or s[3] is not None for s in states):
            raise ValueError("both lanes must be available")
        self.histories = frozenset((key(s[0]), key(s[1])) for s in states)
        self.model = model
        self.b = {}
        self.forecast = None
        for op in OPS:
            x, y = candidates(answer, states, op)
            self.b[op] = x[0], y[0]
            forecast = (x[1], y[1])
            if self.forecast is not None and forecast != self.forecast:
                raise ValueError("this forecast requires the current kind")
            self.forecast = forecast

    def first(self, op):
        _check_op(op)
        return self.model.missing(self.histories, op, self.b, self.forecast)

    def paired(self, a, b):
        winner, strong = self.model.direction(self.histories, a, b)
        base = tuple(self.b[a][j] if self.b[a][j] == self.b[b][j] else self.forecast[j]
                     for j in (0, 1))
        if not winner:
            return base, base, base, base
        best = (self.b[a][0], self.b[b][1]) if winner == 1 else (self.b[b][0], self.b[a][1])
        return base, best, best if strong else base, tuple(x | y for x,y in zip(best,base))
