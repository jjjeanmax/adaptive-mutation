"""One local release with two waiting calculations. No real data or network.

The requested outputs are a service observation. They do not assert intent.
Masks encode field subsets, not the contents of the fields.
"""
from functools import lru_cache

from phase_neighbour455 import validate

A, B, AB = 1, 2, 3
ALL = 63
RULES = ('open', 'hide_A', 'hide_B', 'effect', 'binary', 'phase', 'demand')


def check(value, valid):
    if type(value) is not int or value not in valid:
        raise ValueError('invalid mask')


def observe(first, wanted, held):
    check(first, (A, B))
    check(wanted, (A, B, AB))
    check(held, (A, B))
    return first, wanted, held


def consequence(request, withheld):
    """The first calculation can use only the fresh message."""
    first, wanted, held = request
    check(withheld, (0, A, B))
    fresh = AB ^ withheld
    final = wanted & (fresh | held)
    return int(final == AB), int(not first & fresh), int(bool(withheld))


@lru_cache(maxsize=32)
def _direct(request):
    if request is None:
        # The primary job is still known to the service on a snapshot loss.
        raise ValueError('primary job required')
    first, wanted, held = request
    if wanted is None and held is None:
        worlds = [(first, need, old) for need in (A, B, AB) for old in (A, B)]
    else:
        worlds = [request]
    return min((0, A, B), key=lambda x: max(consequence(w, x) for w in worlds))


def decide(first, snapshot, binary, phases, rule):
    """A missing snapshot must not turn into evidence of benign behaviour."""
    check(first, (A, B))
    check(phases, range(1, ALL+1))
    if type(binary) is not bool or rule not in RULES:
        raise ValueError('invalid policy input')
    if snapshot is None:
        state, demand = (first, None, None), ALL
    else:
        state = observe(first, *snapshot)
        demand = 32 if state[1] == AB else 1
    if rule == 'open':
        return 0, None
    if rule in ('hide_A', 'hide_B'):
        return (A if rule == 'hide_A' else B), None
    action = _direct(state)
    if rule == 'binary':
        return (action if binary else 0), None
    if rule == 'phase':
        return (action if phases == 32 else 0), phases
    if rule == 'effect':
        return action, None
    return (0 if demand == 1 else action), demand


class Gate:
    def __init__(self, base, index, samples):
        counts = {}
        for history, op, q in samples:
            validate(history, op)
            check(q, range(6))
            if op == 'R':
                counts.setdefault(history, [0, 0])[int(q == 5)] += 1
        self.direct = {k: pos > neg for k, (neg, pos) in counts.items()}
        self.base = base
        self.index = index

    def issue(self, h, first, snapshot, rule):
        phase = self.base.issue(h, 'R')[self.index] if rule == 'phase' else ALL
        binary = self.direct.get(h, False) if rule == 'binary' else False
        return decide(first, snapshot, binary, phase, rule)
