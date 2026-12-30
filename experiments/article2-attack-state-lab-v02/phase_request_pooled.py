"""Passive per-stream estimator fitted on a pool of labelled training histories.

One serialized stream per instance. The caller must supply a verified stream
binding. Answers are bit sets, never action permissions or proof of intent.
No identifiers, duration, workload source or current reply enter issue().
"""
from collections import deque
from types import MappingProxyType

ALL = 63
OPS = tuple("GDCOHJRX")
DEPTH = 32
SUPPORT = 12
START = 1
# Low four bits hold the current operation and optional diagnostic flag.
# Each older observation adds five bits (START or operation and outcome).
LIMIT = 256


def _index(op):
    if type(op) is not str or op not in OPS:
        raise ValueError("invalid operation")
    return OPS.index(op)


def _check_status(status):
    if type(status) is not int or not 100 <= status <= 599:
        raise ValueError("invalid status")


def _mask(counts):
    total = sum(counts)
    if total < SUPPORT:
        return 0
    answer = mass = 0
    for i in sorted(range(6), key=counts.__getitem__, reverse=True):
        answer |= 1 << i
        mass += counts[i]
        if 20 * mass >= 19 * total:
            return answer | sum(1 << j for j, n in enumerate(counts) if n == counts[i])
    raise AssertionError("invalid histogram")


def fit(streams, *, sticky=False, start=True):
    """Fit once. sticky=True retains the old accepted-open flag as a control."""
    counts = {}
    for stream in streams:
        past = deque([START] if start else [], maxlen=DEPTH)
        accepted = False
        for op, status, phase in stream:
            key = index = _index(op)
            _check_status(status)
            if type(phase) is not int or not 0 <= phase < 6:
                raise ValueError("invalid training phase")
            if sticky and accepted:
                key |= 8
            counts.setdefault(key, [0] * 6)[phase] += 1
            for i, token in enumerate(past):
                key |= token << (4 + 5 * i)
                counts.setdefault(key, [0] * 6)[phase] += 1
            past.appendleft(2 + 2 * index + (status == 200))
            accepted |= op == "O" and status == 200
    # Support cannot increase when older observations are added to the key.
    table = {k: v for k, c in counts.items() if (v := _mask(c))}
    return PooledModel(table, sticky, start)


class PooledModel:
    def __init__(self, table, sticky, start):
        self.table = MappingProxyType(table)
        self.sticky = sticky
        self.start = start

    def stream(self):
        return Stream(self)


class Stream:
    def __init__(self, model):
        self._model = model
        self._pending = None
        self._opened = (0,)
        self._past = deque([(START,)] if model.start else [], maxlen=DEPTH)

    def issue(self, op):
        """Return the union over compatible histories if earlier replies were lost."""
        if self._pending is not None:
            raise ValueError("previous request still pending")
        index = _index(op)
        self._pending = index
        table = self._model.table
        live = [index | flag for flag in self._opened]
        if any(key not in table for key in live):
            return ALL
        answer = 0
        for i, tokens in enumerate(self._past):
            more = []
            for key in live:
                for token in tokens:
                    child = key | (token << (4 + 5 * i))
                    if child in table:
                        more.append(child)
                    else:
                        answer |= table[key]
            if len(more) > LIMIT:
                return ALL
            if not more or answer == ALL:
                return answer
            live = more
        for key in live:
            answer |= table[key]
        return answer

    def finish(self, status):
        """Append a completed observation. None means a missing reply."""
        if self._pending is None:
            raise ValueError("no request pending")
        if status is not None:
            _check_status(status)
        base = 2 + 2 * self._pending
        self._past.appendleft((base, base + 1) if status is None else (base + (status == 200),))
        if self._model.sticky and OPS[self._pending] == "O":
            if status == 200:
                self._opened = (8,)
            elif status is None and 0 in self._opened:
                self._opened = (0, 8)
        self._pending = None
