"""Online pre-dispatch estimate with delayed, in-order completions.

One Pending object belongs to a single serial FIFO enrollment. It sees only
published symbols and already received codes. Never revise an issued answer.
"""
from collections import deque

from phase_scope467 import ALPHABET, _fit, _grid, infer
from phase_request_graph402 import _check_code


def build(lines, *, direct=False, cap=8192):
    if type(direct) is not bool or type(cap) is not int or cap <= 0:
        raise ValueError('bad bounds or model')
    codes, options = _fit(lines, direct)
    order, nodes = [], {}

    def intern(weights):
        key = _grid(weights, 64)
        if key not in nodes:
            if len(nodes) == cap:
                raise ValueError('too many states')
            nodes[key] = {}
            order.append(key)
        return nodes[key]

    first = intern({None: 1.0})
    for key in order:
        weights = {v: n/64 for v, n in key}
        for op in sorted(ALPHABET):
            partial, report = infer(options, weights, op, None)
            done = {k: intern(infer(options, weights, op, k)[0]) for k in sorted(codes[op])}
            nodes[key][op] = report[0], intern(partial), done
    return first, len(nodes)


class Pending:
    """Retain the last fully observed posterior and an unresolved suffix.

    For a missing response, the None transition marginalizes across codes.
    On acknowledgment, advance the committed posterior by the exact code.
    Replay only the unfinished suffix, once, on the next issue after updates.
    """
    __slots__ = ('root', 'committed', 'tail', 'open', 'dirty', 'limit', 'closed')

    def __init__(self, root, *, limit=128):
        if type(limit) is not int or limit <= 0:
            raise ValueError('bad capacity')
        self.root = self.committed = self.tail = root
        self.open = deque()
        self.limit, self.dirty, self.closed = limit, False, False

    def begin(self, op):
        if self.closed or type(op) is not str or op not in ALPHABET:
            raise ValueError('bad symbol or closed enrollment')
        if len(self.open) == self.limit:
            raise BufferError('pending capacity exhausted')
        if self.dirty:
            self.tail = self.committed
            for _, prior in self.open:
                self.tail = self.tail[prior][1]
            self.dirty = False
        mask, self.tail, _ = self.tail[op]
        token = object()
        self.open.append((token, op))
        return token, mask

    def finish(self, token, code):
        if self.closed or not self.open or self.open[0][0] is not token:
            raise ValueError('wrong enrollment or order')
        _check_code(code)
        op = self.open.popleft()[1]
        _, partial, done = self.committed[op]
        self.committed = partial if code is None else done.get(code, self.root)
        self.dirty = True

    def close(self):
        if self.open:
            raise ValueError('outstanding calls')
        self.closed = True
