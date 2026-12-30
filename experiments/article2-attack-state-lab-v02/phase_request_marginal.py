"""Passive per-task projection over compatible *training positions*.

The caller supplies one serial, already bound task generation. A missing
operation class retains the method. Missing outcomes are never called
failures. Results are hypotheses and confer no authority to act.
"""
from functools import lru_cache

from phase_request_pooled import ALL, DEPTH, OPS, SUPPORT, _check_status, _index, _mask

GET = sum(1 << OPS.index(k) for k in "GDCRX")
OPEN = 1 << OPS.index("O")
POST = OPEN | sum(1 << OPS.index(k) for k in "HJ")
START = 1


def choices(method, op):
    if type(method) is not str or method not in ("GET", "POST"):
        raise ValueError("unrecognized method")
    group = GET if method == "GET" else POST
    if op is None:
        return group
    bit = 1 << _index(op)
    if not bit & group:
        raise ValueError("route contradicts method")
    return bit


def symbols(group, status):
    if type(group) is not int or group <= 0 or (group & ~GET and group & ~POST):
        raise ValueError("invalid operation set")
    if status is not None:
        _check_status(status)
    value = 3 if status is None else 1 << int(status == 200)
    return sum(value << (2 + 2 * i) for i in range(len(OPS)) if group >> i & 1)


def _members(bits):
    while bits:
        bit = bits & -bits
        yield bit.bit_length() - 1
        bits ^= bit


def _compatible(row, options):
    if options & (options - 1) == 0:
        return row[options.bit_length()-1]
    result = 0
    for i in _members(options):
        result |= row[i]
    return result


def _bits(columns):
    return tuple(int.from_bytes(c, "little") for c in columns)


def _frequent(rows, masks):
    return [(v & rows).bit_count() for v in masks]


def _leaders(counts):
    n = max(counts)
    return sum(1 << q for q, x in enumerate(counts) if x and x == n)


class _Index:
    """One bit per training position, grouped by the current operation."""

    def __init__(self, examples):
        width = (len(examples) + 7) // 8
        phase = [bytearray(width) for _ in range(6)]
        group = bytearray(width)
        cols = [[bytearray(width) for _ in range(2 + 2 * len(OPS))]
                for _ in range(DEPTH)]
        for row, (source, label, history) in enumerate(examples):
            k, bit = row >> 3, 1 << (row & 7)
            phase[label][k] |= bit
            if source:
                group[k] |= bit
            for column, token in zip(cols, history):
                column[token][k] |= bit
        self.labels = _bits(phase)
        self.second = int.from_bytes(group, "little")
        self.columns = tuple(map(_bits, cols))
        self.every = (1 << len(examples)) - 1


class Marginal:
    """Conditional frequencies for two training sources, at one common depth."""

    def __init__(self, first, second):
        samples = [[] for _ in OPS]
        for source, cohort in enumerate((first, second)):
            for stream in cohort:
                history = (0,)  # index of the distinct start bit
                for op, status, label in stream:
                    i = _index(op)
                    _check_status(status)
                    if type(label) is not int or not 0 <= label < 6:
                        raise ValueError("invalid training phase")
                    samples[i].append((source, label, history))
                    history = (2 + 2 * i + (status == 200),) + history[:DEPTH-1]
        self._indexes = tuple(_Index(rows) for rows in samples)
        self._lookup = lru_cache(maxsize=16384)(self._projection)

    def stream(self):
        return Stream(self)

    def _projection(self, ops, history):
        cohort = [self._indexes[i] for i in _members(ops)]
        found = [ds.every for ds in cohort]
        if sum(m.bit_count() for m in found) < SUPPORT:
            return ALL
        for depth, allowed in enumerate(history):
            subset = [m & _compatible(ds.columns[depth], allowed)
                      for m, ds in zip(found, cohort)]
            if sum(m.bit_count() for m in subset) < SUPPORT:
                break
            found = subset
        combined, second = [0]*6, [0]*6
        for mask, ds in zip(found, cohort):
            if not mask:
                continue
            for q, n in enumerate(_frequent(mask, ds.labels)):
                combined[q] += n
            for q, n in enumerate(_frequent(mask & ds.second, ds.labels)):
                second[q] += n
        first = [x - y for x, y in zip(combined, second)]
        return _mask(combined) | _leaders(first) | _leaders(second)


class Stream:
    def __init__(self, model):
        self._model = model
        self._history = (START,)
        self._pending = None

    def issue(self, method, op):
        if self._pending is not None:
            raise ValueError("previous request still pending")
        group = choices(method, op)
        result = self._model._lookup(group, self._history)
        self._pending = group
        return result

    def finish(self, status, *, confirmed=None):
        """Refine a prior operation only on a trusted confirmation at close."""
        group = self._pending
        if group is None:
            raise ValueError("no request pending")
        if confirmed is not None:
            if (type(confirmed) is not int or confirmed <= 0 or confirmed & ~group):
                raise ValueError("inconsistent closing confirmation")
            group = confirmed
        self._history = (symbols(group, status),) + self._history[:DEPTH-1]
        self._pending = None
