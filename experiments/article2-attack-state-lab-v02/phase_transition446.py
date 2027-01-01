"""One-pass phase prior with a change-context guard from training alone."""
from types import MappingProxyType
from phase_first_evidence446 import First, Online
from phase_pair_evidence446 import PairEvidence, OPS, _check_op

POLICIES = ("backoff", "late", "relative", "strong", "change", "rare_change",
            "support", "include", "union", "other_support")


class Training(PairEvidence):
    def __init__(self, examples):
        counts, changes = [], {}
        for history, op, previous, current in examples:
            if current not in range(6) or previous is not None and previous not in range(6):
                raise ValueError("invalid training phases")
            counts.append((history,op))
            if history and None not in history and previous is not None and previous != current:
                key = history, op
                changes[key] = changes.get(key,0) | 1<<current
        super().__init__(counts)
        self.changes = MappingProxyType(changes)


class Guard(First):
    def one(self, op, j):
        b, f = self.b[op][j], self.forecast[j]
        transitions = 0
        strong = use = available = True
        support = False
        for h in self.histories:
            u, v = h[j], h[1-j]
            freq = self.model.freq
            transitions |= self.model.changes.get((u,op),0)
            a, z = freq.get((u,op),0), freq.get((v,op),0)
            support |= a > 0
            available &= z > 0
            left = (1+a) * (8+sum(freq.get((v,x),0) for x in OPS))
            right = (1+z) * (8+sum(freq.get((u,x),0) for x in OPS))
            use &= right > left
            strong &= right >= 19*left
        if not use:
            return (b,)*len(POLICIES)
        return (b,b,f,f if strong else b,b if transitions else f,
                b if transitions or not strong else f,b if support else f,
                f|transitions,b|f,f if available else b)


class Causal(Online):
    def issue(self, op):
        _check_op(op)
        if self.issued is not None or self.busy >= 2:
            raise ValueError("invalid admission")
        if not self.busy:
            states = frozenset(self.cursor.cursor.stream.states)
            rows = self.cache.first(states, op)
            self.previous = states, op
            if rows[0] != self.cursor.issue(op)[3]:
                raise RuntimeError("baseline changed")
        else:
            b = self.cursor.issue(op)[3]
            if self.previous is None:
                rows = (b,)*len(POLICIES)
            else:
                states, prior = self.previous
                second = self.cache.prepare(states).paired(prior, op)[1]
                rows = (b,) + (second,)*(len(POLICIES)-1)
            self.previous = None
        self.issued = op
        return rows
