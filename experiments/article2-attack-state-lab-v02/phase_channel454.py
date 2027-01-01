"""Early per-task estimates on a trusted, serial dispatcher.

Each incarnation owns one private endpoint. The object capability never
crosses the process boundary. This does not authenticate a remote sender.
Frames contain completed replies only. A gap at the *source* is explicit.
"""
from dataclasses import dataclass

from phase_request_graph402 import ALL, _check_op, _check_code
from phase_explicit_gap447 import METHODS

BASE = METHODS.index('returns')


@dataclass(frozen=True, slots=True)
class Frame:
    channel: object
    index: int
    operation: str
    tail: tuple


def valid(item):
    if item is None:
        return
    if type(item) is not tuple or len(item) != 2 or item[1] is None:
        raise ValueError('incomplete receipt')
    _check_op(item[0])
    _check_code(item[1])


class Origin:
    """Rotate the capability and create fresh observers on every reuse."""
    def __init__(self):
        self.channel = object()
        self.index = 0
        self.tail = ()
        self.pending = None

    def begin(self, operation):
        _check_op(operation)
        if self.pending is not None:
            raise RuntimeError('overlapping requests on one endpoint')
        self.pending = Frame(self.channel, self.index, operation, self.tail)
        return self.pending

    def complete(self, frame, code):
        if self.pending is None or self.pending is not frame:
            raise ValueError('mismatched delivery')
        item = None if code is None else (frame.operation, code)
        valid(item)
        self.tail = self.tail[-2:] + (item,)
        self.pending = None
        self.index += 1


class Watcher:
    """One subscriber. Never shorten the historical window across loss."""
    def __init__(self, channel, frozen, *, recover=True):
        self.channel = channel
        self.model = frozen
        self.recover = recover
        self.last = -1
        self.current = None
        self.known = {}
        self.failed = False

    def issue(self, frame):
        if self.failed or frame is None:
            return ALL
        if (type(frame) is not Frame or frame.channel is not self.channel
                or type(frame.index) is not int or frame.index <= self.last
                or type(frame.tail) is not tuple or len(frame.tail) != min(3, frame.index)):
            self.failed = True
            return ALL
        i = frame.index
        try:
            _check_op(frame.operation)
            for k, item in enumerate(frame.tail, i-len(frame.tail)):
                valid(item)
                if self.recover and item is not None:
                    if k in self.known and self.known[k] != item:
                        raise ValueError('contradictory receipt')
                    self.known[k] = item
        except ValueError:
            self.failed = True
            return ALL
        self.last = i
        self.current = frame
        self.known = {k:v for k,v in self.known.items() if k >= i-3}
        history = tuple(self.known.get(k) for k in range(max(0,i-3),i))
        if None in history:
            return ALL
        return self.model.issue(history, history, frame.operation)[BASE]

    def observe(self, frame, code):
        if self.failed or frame is None or code is None:
            return
        if (type(frame) is not Frame or frame.channel is not self.channel
                or frame is not self.current):
            self.failed = True
            return
        item = (frame.operation, code)
        try:
            valid(item)
            if frame.index in self.known and self.known[frame.index] != item:
                raise ValueError('conflicting duplicate')
        except ValueError:
            self.failed = True
            return
        self.known[frame.index] = item
