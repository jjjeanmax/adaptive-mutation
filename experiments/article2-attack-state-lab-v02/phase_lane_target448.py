"""Streaming features for two serial clients with ambiguous simultaneous calls.

A caller must deliver every request type before its registration and a
client lane for each completed request. A missing result is None. A zero
mask indicates an impossible lane, never permission to act. Clock, role,
job name, phase and the next request are not inputs to the predictor.
"""
from functools import lru_cache

from phase_prepared440 import OPS
from phase_request_graph402 import _check_op, _check_code


DEPTH = 7
ZERO = (0,) * (len(OPS)+3)
FITS = ("own", "paired", "both")
VIEWS = ("full", "loss", "blind")
ARMS = ("own", "paired", "both", "agree", "mass", "loss", "blind")


def compatible(a, b):
    return a is None or b is None or a == b


@lru_cache(maxsize=16384)
def vector(history, kind, other):
    # One-hot types, plus explicit presence, delivered result and retirement.
    # Start padding and the absence of a code have distinct representations.
    data = [int(kind == x) for x in OPS]
    data.extend(int(x in other) for x in OPS)
    for types, status, flag in reversed(history):
        data.extend(int(bool(types & (1 << k))) for k in range(len(OPS)))
        data.extend((1, -1 if status is None else status, int(flag)))
    data.extend(ZERO * (DEPTH-len(history)))
    return tuple(data)


class Trace:
    """Return a feature row for each currently possible lane.

    A history slot is recorded once at the client return. Later completions
    never go back to disambiguate its set of possibilities.
    """
    def __init__(self):
        self.open = {(None, None)}
        self.history = [(), ()]
        self.kind = None

    def issue(self, kind):
        _check_op(kind)
        if self.kind is not None:
            raise ValueError("unregistered request")
        rows = [None, None]
        for j in (0, 1):
            other = {s[1-j][0] if s[1-j] else None for s in self.open if s[j] is None}
            if other:
                rows[j] = vector(self.history[j], kind, frozenset(other))
        if rows == [None, None]:
            raise ValueError("excess concurrency")
        self.kind = kind
        return tuple(rows)

    def registered(self, code, flag=False):
        _check_code(code)
        if type(flag) is not bool or self.kind is None:
            raise ValueError("invalid registration")
        cell = self.kind, code, flag
        self.open = {(old[0], cell) if i else (cell, old[1])
                     for old in self.open for i in (0, 1) if old[i] is None}
        self.kind = None

    def returned(self, lane, code):
        _check_code(code)
        if self.kind is not None or type(lane) is not int or lane not in (0, 1):
            raise ValueError("invalid return")
        possible, kinds, flags = set(), 0, []
        for state in self.open:
            cell = state[lane]
            if cell and compatible(code, cell[1]):
                possible.add((state[0], None) if lane else (None, state[1]))
                kinds |= 1 << OPS.index(cell[0])
                flags.append(cell[2])
        if not possible:
            raise ValueError("unmatched return")
        self.open = possible
        self.history[lane] = self.history[lane][1-DEPTH:] + ((kinds, code, all(flags)),)

    def check_end(self):
        if self.kind is not None or self.open != {(None, None)}:
            raise ValueError("missing return")


def masks(probs):
    """Modes and smallest upper level set containing at least 95% of mass."""
    units = [round(x*10**10) for x in probs]
    if len(units) != 6 or min(units) < 0 or abs(sum(units)-10**10) > 6:
        raise ValueError("invalid phase scores")
    mode = high = 0
    mass = 0
    for v in sorted(set(units), reverse=True):
        for q, x in enumerate(units):
            if x == v:
                high |= 1 << q
                mass += v
        if not mode:
            mode = high
        if 20*mass >= 19*sum(units):
            return mode, high
    raise ValueError("empty phase scores")


class Forest:
    def __init__(self, examples):
        import numpy as np
        from sklearn.ensemble import ExtraTreesClassifier
        self.models = {}
        for tag in FITS:
            data, labels = examples[tag]
            if set(labels) != set(range(6)) or len(labels) != len(data):
                raise ValueError("six phases required")
            model = ExtraTreesClassifier(n_estimators=48, max_features="sqrt",
                                         min_samples_leaf=2, max_depth=18,
                                         bootstrap=False, random_state=448, n_jobs=1)
            model.fit(np.asarray(data, dtype=np.float32), labels)
            self.models[tag] = model
        self.table = {None: (0, 0, 0, 0, 0)}

    def prepare(self, inputs):
        """Cache independent rows in a batch. No order or labels are supplied."""
        import numpy as np
        unique = sorted(set(inputs).difference(self.table))
        if not unique:
            return
        data = np.asarray(unique, dtype=np.float32)
        values = [self.models[tag].predict_proba(data).tolist() for tag in FITS]
        for row, (a, b, d) in zip(unique, zip(*values, strict=True), strict=True):
            single = masks(a)[0]
            paired, mass = masks(b)
            self.table[row] = single, paired, masks(d)[0], single | paired, mass

    def select(self, rows):
        full, loss, blind = rows
        return (*self.table[full], self.table[loss][1], self.table[blind][1])

    def issue(self, rows):
        if len(rows) != len(VIEWS) or any(len(view) != 2 for view in rows):
            raise ValueError("need two lanes in each view")
        self.prepare(v for view in rows for v in view)
        return tuple(zip(*(self.select(v) for v in zip(*rows, strict=True)), strict=True))
