"""Passive atomic delivery of three phase sets at one SQLite statement entry.

A single writer and a serialized, nonwaiting reader share a fresh cell.
No attempt may overtake an earlier attempt. The caller must pass the exact
group of requests and the same scope as for the original single forecast.
"""
from ctypes import c_char_p

from phase_request_sqlite_probe import Native, U, PTR, FIELDS, MAX, WIDTH, group

ALL = 63
UNKNOWN = (1 << 18) - 1


def split(value):
    if type(value) is not int or not 1 <= value <= UNKNOWN:
        raise ValueError('bad word')
    a, b, c = value & ALL, (value >> 6) & ALL, value >> 12
    if not a or not b or not c:
        raise ValueError('empty set')
    return a, b, c


def flatten(triples):
    if type(triples) is not tuple or not 1 <= len(triples) <= WIDTH:
        raise ValueError('bad group')
    if any(not isinstance(row, tuple) or len(row) != 3 or
           any(type(mask) is not int or not 1 <= mask <= ALL for mask in row)
           for row in triples):
        raise ValueError('bad triple')
    return bytes(mask for row in triples for mask in row)


class Probe(Native):
    def __init__(self, path, cell, *, executor):
        super().__init__(path, cell, executor=executor)
        fn = self.lib.publish_comparison
        fn.argtypes = [PTR, U, U, U, U, U, c_char_p]
        fn.restype = U
        self._commit = fn
        self._single = self.lib.publish_answers

    def commit(self, gen, first, opened, issued, width, payload, *, triple):
        """Pass fixed-length bytes to the validated publisher.

        Reject non-integers and overflow before ctypes can narrow them.
        Checking the bytes, actual clock, and generation is part of the C
        call, before any write. The length check must precede that call.
        """
        if (self.executor or self.closed or type(triple) is not bool or
                type(payload) is not bytes or type(width) is not int or
                not 1 <= width <= WIDTH or len(payload) != (3 if triple else 1)*width or
                type(gen) is not int or not 0 < gen <= MAX or
                type(first) is not int or not 0 < first <= MAX-width+1 or
                type(opened) is not int or type(issued) is not int or
                not 0 < opened <= issued <= MAX):
            raise ValueError('bad publication')
        fn = self._commit if triple else self._single
        ready = fn(self.cell, gen, first, opened, issued, width, payload)
        if not ready:
            raise ValueError('inconsistent clock, generation or mask')
        return ready

    def read(self, mode, gen, first, n, opened, issued, payload):
        if type(mode) is not int or mode != 4:
            return super().read(mode, gen, first, n, opened, issued, payload)
        if (not self.executor or self.closed or type(payload) is not bytes or
                type(n) is not int or n not in (1, 256) or type(issued) is not int or issued):
            raise ValueError('bad comparison')
        width = len(payload)
        group(gen, first, opened, width)
        if not self.lib.read_values(4, gen, first, n, opened, 0, width, payload, self.data):
            raise ValueError('comparison rejected')
        return [self.data[i:i+FIELDS] for i in range(0, width*FIELDS, FIELDS)]
