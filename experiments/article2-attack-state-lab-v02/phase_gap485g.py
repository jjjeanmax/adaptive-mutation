"""One-position inference between successive observations on a serial lane.

The 484C base cursors never consume inferred operations. A completion has
no operation attached. Only the first one follows the last known symbol.
"""
from functools import lru_cache
from math import fsum

from phase_overlap484c import Early
from phase_request_graph402 import _check_code
from phase_scope467 import ALPHABET, _fit, _grid, infer

OPS = tuple(sorted(ALPHABET))
ROOT = ((None, 64),)
RULES = ('event', 'simple', 'count', 'last', 'all', 'direct_all')


def weights(row):
    return {v: n/64 for v, n in row}


def recover(old, options):
    """The numeric ID of every reachable base state denotes one exact grid."""
    grids = [None]*len(old.phase)
    grids[0] = ROOT
    for i, table in enumerate(old.phase):
        if grids[i] is None or set(table) != ALPHABET:
            raise ValueError('incomplete phase model')
        p = weights(grids[i])
        for op in OPS:
            posterior, masks = infer(options, p, op, None)
            grid = _grid(posterior, 64)
            j, mask = table[op]
            if mask != masks[0] or not 0 <= j < len(grids) or grids[j] not in (None, grid):
                raise ValueError('inconsistent phase model')
            grids[j] = grid
    return tuple(grids)


def transition(options, row, op, status):
    """For an absent operation, sum UNNORMALIZED edges over every symbol."""
    if not row:
        return ()
    out = {}
    for previous, n in row:
        for symbol in OPS if op is None else (op,):
            for target, _, w in options(previous, symbol, status):
                out[target] = out.get(target, 0.) + (n/64)*w
    normal = fsum(out.values())
    if not normal:
        return ()
    return _grid({k: w/normal for k, w in out.items()}, 64)


class Model:
    def __init__(self, base, lines):
        self.base = base
        _, phase = _fit(lines, False)
        _, direct = _fit(lines, True)
        self.grids = recover(base, phase)

        @lru_cache(maxsize=16384)
        def advance(is_direct, row, op, status):
            return transition(direct if is_direct else phase, row, op, status)

        @lru_cache(maxsize=8192)
        def prepare(is_direct, row):
            if not row:
                return dict.fromkeys(OPS, 63)
            p = weights(row)
            choices = direct if is_direct else phase
            return {op: infer(choices, p, op, None)[1][0] for op in OPS}

        self.advance = advance
        self.prepare = prepare


class Lane:
    """Track only the current ambiguous interval and the unmodified base."""
    __slots__ = ('model', 'old', 'before', 'op', 'first', 'n', 'count',
                 'all_codes', 'direct', 'answers')

    def __init__(self, model):
        self.model = model
        self.old = Early(model.base)
        self.before = self.op = self.first = self.answers = None
        self.n = 0

    def completed(self, status):
        _check_code(status)
        if self.op is None or status is None:
            raise ValueError('a genuine completion must follow a known request')
        self.old.completed(status)
        self.n += 1
        if self.n == 1:
            self.first = status
            return
        step, prepare = self.model.advance, self.model.prepare
        if self.n == 2:
            # First complete the known operation. The direct posterior is a
            # point mass at its token whenever the token has training support.
            self.count = self.model.grids[self.old.p]
            self.all_codes = step(False, self.before, self.op, self.first)
            self.direct = step(True, ROOT, self.op, self.first)
        # Replacing the last code must forget earlier codes, not condition
        # on them. Both count and last start from the same unlabelled prior.
        last = step(False, self.count, None, status)
        self.count = step(False, self.count, None, None)
        self.all_codes = step(False, self.all_codes, None, status)
        self.direct = step(True, self.direct, None, status)
        self.answers = (prepare(False, self.count), prepare(False, last),
                        prepare(False, self.all_codes), prepare(True, self.direct))

    def request(self, op):
        before = self.model.grids[self.old.p]
        phase, direct, event, simple = self.old.request(op)
        if self.answers is None:
            answers = event, event, event, event
        else:
            count, last, all_codes, direct_all = self.answers
            answers = count[op], last[op], all_codes[op], direct_all[op]
        self.before, self.op, self.n = before, op, 0
        self.first = self.answers = None
        # Retain phase and direct only to check the original commitment.
        return (phase, direct, event, simple, *answers)
