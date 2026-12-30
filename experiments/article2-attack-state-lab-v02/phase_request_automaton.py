"""Indexed phase masks for a trusted, serial stream with confirmed operations.

Compile the exact part of Marginal as a suffix automaton. One table is shared
across callers. Each caller owns one Stream per generation. No clocks, role,
case numbers, current result, or future queries are available at prediction.
"""
from collections import Counter, defaultdict, deque

import phase_request_marginal as m
from phase_request_pooled import _check_status, _index, _mask

_START = 0
_OPS = len(m.OPS)
_WIDTH = 2 + 2 * _OPS
_KEYS = tuple(1 << i for i in range(_OPS)) + (m.GET, m.POST)
_COLUMN = {group: i for i, group in enumerate(_KEYS)}


def _windows(first, second):
    counts = Counter()
    for source, cohort in enumerate((first, second)):
        for stream in cohort:
            tail = bytes([_START])
            for op, status, label in stream:
                i = _index(op)
                _check_status(status)
                if type(label) is not int or not 0 <= label < 6:
                    raise ValueError("invalid training phase")
                counts[tail, i, 6 * source + label] += 1
                tail = (tail + bytes([2 + 2*i + (status == 200)]))[-m.DEPTH:]
    return counts


def _supported(windows):
    # For each suffix keep both per-operation and pooled method counts.
    # After an unsupported method, no longer suffix can regain support.
    active = [(h, i, _COLUMN[m.GET if (1 << i) & m.GET else m.POST], q, count)
              for (h, i, q), count in windows.items()]
    for size in range(m.DEPTH + 1):
        layer = defaultdict(lambda: [0]*12)
        for h, i, method, q, count in active:
            suffix = h[-size:] if size else b''
            layer[suffix, i][q] += count
            layer[suffix, method][q] += count
        supported = set()
        for (h, i), counts in layer.items():
            if sum(counts) >= m.SUPPORT:
                supported.add((h, i))
                a, b = counts[:6], counts[6:]
                both = [u + v for u, v in zip(a, b)]
                yield h, i, _mask(both) | m._leaders(a) | m._leaders(b)
        active = [r for r in active if len(r[0]) > size and
                  (r[0][-size:] if size else b'', r[2]) in supported]
        if not active:
            break


def _tables(windows):
    edges = [[0]*_WIDTH]
    masks = [[0]*len(_KEYS)]
    for suffix, column, mask in _supported(windows):
        state = 0
        for symbol in suffix:
            if not edges[state][symbol]:
                edges[state][symbol] = len(edges)
                edges.append([0]*_WIDTH)
                masks.append([0]*len(_KEYS))
            state = edges[state][symbol]
        masks[state][column] = mask

    # Breadth-first failure links. Each column inherits its own longest
    # supported suffix, even if another column has a longer exact match.
    failure = [0]*len(edges)
    masks[0] = [x or m.ALL for x in masks[0]]
    queue = deque(state for state in edges[0] if state)
    while queue:
        state = queue.popleft()
        parent = failure[state]
        masks[state] = [x or y for x, y in zip(masks[state], masks[parent])]
        for symbol, child in enumerate(edges[state]):
            back = edges[parent][symbol]
            if child:
                failure[child] = back
                queue.append(child)
            else:
                edges[state][symbol] = back
    return tuple(map(tuple, edges)), tuple(map(tuple, masks))


class Compiled:
    """Build from reusable sequences, including when inputs are iterators."""

    def __init__(self, first, second):
        a, b = (tuple(tuple(s) for s in group) for group in (first, second))
        self.base = m.Marginal(a, b)
        self.step, self.output = _tables(_windows(a, b))

    def stream(self):
        return Stream(self)


class Stream:
    def __init__(self, model):
        self._model = model
        self._history = (m.START,)
        self._state = model.step[0][_START]
        self._pending = None
        self.remaining = 0

    def issue(self, method, op):
        if self._pending is not None:
            raise ValueError("previous request still pending")
        group = m.choices(method, op)
        if self.remaining:
            answer = self._model.base._lookup(group, self._history)
        else:
            answer = self._model.output[self._state][_COLUMN[group]]
        self._pending = group
        return answer

    def finish(self, status, *, confirmed=None):
        group = self._pending
        if group is None:
            raise ValueError("no request pending")
        if confirmed is not None:
            if (type(confirmed) is not int or confirmed <= 0 or confirmed & ~group):
                raise ValueError("inconsistent closing confirmation")
            group = confirmed
        symbol = m.symbols(group, status)
        self._history = (symbol,) + self._history[:m.DEPTH-1]
        if symbol & (symbol-1):
            self._state = 0
            self.remaining = m.DEPTH
        else:
            self._state = self._model.step[self._state][symbol.bit_length()-1]
            if self.remaining:
                self.remaining -= 1
        self._pending = None
