"""Anonymous two-line phase estimates from correlated, bounded histories.

Both streams consume the same observations. A service response is observed
after issue and may lack its code. A client return identifies an anonymous
line only at completion. Never feed an inferred owner back into the paths.
Only ordered, complete event streams with one clock are supported. Reset
after an error or at a session boundary. Predictions are passive.
"""
from functools import lru_cache
from types import MappingProxyType
from typing import NamedTuple

from phase_line_completion413 import Completion, m
from phase_line_family413 import Tracker, variants
from phase_request_graph402 import ALL

ARMS = ('agree', 'phase_only', 'line_only', 'both', 'guard')


class Recent:
    """A kernel for Completion. A missing code is distinct from a missing call."""
    initial = ()

    def __init__(self, model):
        if model.depth != 3:
            raise ValueError('history depth')

        @lru_cache(maxsize=16384)
        def predict(history, col):
            h = tuple((m.OPS[j], None if code == -1 else code) for j, code in history)
            mask = model.table.get((h, m.OPS[col]), ALL)
            # Zero costs preserve every compatible history on each side.
            return mask, mask, 0

        self.predict = predict

    @staticmethod
    def advance(history, col, code):
        return history[-2:] + ((col, -1 if code is None else code),)


class View(NamedTuple):
    op: int
    states: tuple
    masks: tuple

    def canonical(self, extra=None):
        """Return a label-free key and a permutation bit (None for a tie)."""
        rev = tuple(sorted((b, a) for a, b in self.states))
        left = self.states, (() if extra is None else extra)
        right = rev, (() if extra is None else extra[::-1])
        turn = None if left == right else int(right < left)
        return (self.op, *min(left, right)), turn


def snapshot(stream, t, method, op):
    result = stream.issue_at(t, method, op)
    col, proposals = stream.proposals
    # Keep correlated alternatives. Marginal sets would introduce impossible
    # pairs. Elapsed times and current outcome are absent from this key.
    states = set()
    for histories, busy, _, _ in proposals:
        states.add(tuple((h, -1 if p is None else p[0])
                         for h, p in zip(histories, busy, strict=True)))
    return View(col, tuple(sorted(states)), result.support)


class Training:
    """Known groups must agree within and between the two training samples."""
    def __init__(self):
        self.examples = {}, {}

    def add(self, sample, view, lane, q):
        if (type(sample) is not int or sample not in (0, 1)
                or type(lane) is not int or lane not in (0, 1)
                or type(q) is not int or not 0 <= q < 6):
            raise ValueError('training label')
        key, turn = view.canonical()
        if turn is None:
            return
        value = lane ^ turn, 1 << q
        table = self.examples[sample]
        if table.setdefault(key, value) != value:
            table[key] = None

    def freeze(self):
        left, right = self.examples
        return MappingProxyType({k: v for k, v in left.items()
                                 if v is not None and right.get(k) == v})


def choices(agree, view, rules):
    """Report separate line and phase substitutions and the guarded joint rule."""
    short = tuple(v if a else 0 for a, v in zip(agree, view.masks, strict=True))
    if not any(agree) or any(a and not b for a, b in zip(agree, short)):
        raise ValueError('incompatible support')
    base = agree, short, agree, short, agree
    if not all(agree):
        return base
    key, turn = view.canonical()
    rule = rules.get(key)
    if turn is None or rule is None:
        return base
    lane, bit = rule
    lane ^= turn
    if not (bit & short[lane] & agree[lane]):
        return base
    def keep(mask):
        return (0, mask) if lane else (mask, 0)
    guard = agree if (agree[0] | agree[1]) & 1 and bit != 1 else keep(bit)
    return agree, short, keep(agree[lane]), keep(short[lane]), guard


class JointEstimate:
    """Independent 413B control and three-completion engine sharing only events."""
    def __init__(self, kernel, graphs, recent, rules, *, timed=True):
        self.base = Completion(kernel, timed=timed)
        self.base.profiles = Tracker(graphs), Tracker(graphs)
        self.recent = Completion(recent, timed=timed)
        self.rules = rules

    def issue_at(self, t, method, op):
        a = self.base.issue_at(t, method, op)
        agree = variants(a.joint, a.local, self.base.proposals[0], self.base.profiles)[2]
        view = snapshot(self.recent, t, method, op)
        return view, choices(agree, view, self.rules)

    def returned(self, t, lane, status, *, elapsed=None):
        for stream in (self.base, self.recent):
            stream.returned(t, lane, status, elapsed=elapsed)

    def observe(self, status, *, occurred=None, elapsed=None):
        for stream in (self.base, self.recent):
            stream.observe(status, occurred=occurred, elapsed=elapsed)
