"""Passive two-lane monitor for complete, ordered headers and callbacks.

One outstanding call per lane. Never revise a completion after emission.
Restart from a known idle boundary after missing events or invalid input.
"""
from functools import lru_cache
from itertools import product

from phase_request_graph402 import _check_code, _check_op
from phase_explicit_gap447 import METHODS, maximum, NONE
from phase_opening451 import START, _advance, estimate

MASKS = ("returns", "cautious", "pool", "support", "typed", "joint", "audit")
BASE = METHODS.index("returns")
PATTERN = (("G", 200), ("O", 401), ("O", 401))


def _known(status):
    _check_code(status)
    if status is None:
        raise ValueError("missing return code")


class Pending:
    """Track all pending assignments. A returned slot may have several types."""
    def __init__(self):
        self.states = {(None, None)}
        self.serial = 0

    def append(self, op, status):
        _check_op(op)
        _known(status)
        slot = (self.serial, op, status)
        choices = set()
        for x, y in self.states:
            if x is None:
                choices.add((slot, y))
            if y is None:
                choices.add((x, slot))
        if not choices:
            raise ValueError("more than two outstanding calls")
        self.states = choices
        self.serial += 1

    def finish(self, lane, status):
        if type(lane) is not int or lane not in (0, 1):
            raise ValueError("invalid lane")
        _known(status)
        choices, possible = set(), set()
        for pair in self.states:
            item = pair[lane]
            if item and item[2] == status:
                possible.add(item)
                choices.add((pair[0], None) if lane else (None, pair[1]))
        if not choices:
            raise ValueError("no compatible request")
        self.states = choices
        return (len(possible) > 1, tuple(sorted({op for _, op, _ in possible})))


class Rule:
    def __init__(self, frozen):
        @lru_cache(maxsize=16384)
        def predict(short, history, kinds, op):
            v = frozen.issue(short, history, op)[BASE]
            if all(a is not None for a, _ in history):
                return v, v, v
            counts = [0] * 6
            for path in product(*kinds):
                h = tuple((k, row[1]) for k, row in zip(path, history, strict=True))
                weights = frozen.table.get(("exact", h, op), NONE)
                for q, n in enumerate(weights):
                    counts[q] += n
            supported = sum(1 << q for q, n in enumerate(counts) if n)
            return v, maximum(counts) or v, supported or v
        self.predict = predict


class History:
    def __init__(self, rule):
        self.rule = rule
        self.short = self.h = self.kinds = ()
        self.coarse = self.typed = START

    def finish(self, options, code):
        ambiguous, kinds = options
        _known(code)
        if (type(ambiguous) is not bool or type(kinds) is not tuple
                or len(kinds) not in (1, 2) or (not ambiguous and len(kinds) != 1)):
            raise ValueError("invalid completion")
        for op in kinds:
            _check_op(op)
        if len(set(kinds)) != len(kinds):
            raise ValueError("duplicate kind")
        visible = None if ambiguous else kinds[0]
        if visible is not None:
            self.short = self.short[-2:] + ((visible, code),)
        self.h = self.h[-2:] + ((visible, code),)
        self.kinds = self.kinds[-2:] + (kinds,)
        self.coarse = _advance(self.coarse, visible, code, True)
        self.typed = frozenset().union(*(_advance(self.typed, k, code, True) for k in kinds))

    def issue(self, op):
        _check_op(op)
        v, pool, support = self.rule.predict(self.short, self.h, self.kinds, op)
        coarse = typed = v
        joint = audit = pool
        if op == "O":
            coarse, typed = estimate(self.coarse, True), estimate(self.typed, True)
            if self.short == PATTERN:
                joint = typed
            elif typed == 4:
                joint = 4
            elif any(count == 2 for count, _ in self.typed):
                joint |= 4
            audit = joint | 1 if joint & 4 else joint
        return v, coarse, pool, support, typed, joint, audit
