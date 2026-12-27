"""Passive two-mask replies for a single local numerical worker.

Spawn one trusted publisher and one serial reader before using the slot.
Both use this host's perf_counter_ns clock and agree on the request order.
The caller supplies a barrier after use and publication, before the next
group. One slot cannot represent concurrent groups or authenticate a peer.
"""
from time import perf_counter_ns as now

from phase_request_history import LIMIT


_MAX = (1 << 64) - 1


def _header(serial, start, n, capacity):
    if (type(serial) is not int or not 1 <= serial <= _MAX or
            type(start) is not int or not 0 <= start <= _MAX or
            type(n) is not int or not 1 <= n <= capacity):
        raise ValueError('invalid numerical group')


class PairDelivery:
    def __init__(self, ctx, capacity=4096):
        if type(capacity) is not int or not 1 <= capacity <= 4096:
            raise ValueError('capacity')
        self._capacity = capacity
        self._lock = ctx.Lock()
        # serial, start, size, publication time, then one word per mask pair
        self._cell = ctx.RawArray('Q', 4 + capacity)
        self._opened = 0
        self._read_time = self._read_start = -1

    def publish(self, serial, start, pairs):
        """Stamp publication inside the lock. A late write is still audited."""
        if type(pairs) is not tuple:
            raise ValueError('pairs')
        n = len(pairs)
        _header(serial, start, n, self._capacity)
        for pair in pairs:
            if (type(pair) is not tuple or len(pair) != 2 or
                    type(pair[0]) is not int or not 1 <= pair[0] <= 63 or
                    type(pair[1]) is not int or not 1 <= pair[1] <= 63):
                raise ValueError('invalid mask pair')
        cell = self._cell
        with self._lock:
            if serial <= cell[0] or start < cell[1]:
                raise ValueError('old group')
            # Do not expose a partial write on a clock failure.
            cell[2] = 0
            for j, (left, right) in enumerate(pairs, 4):
                cell[j] = (left << 6) | right
            stamp = now()
            if type(stamp) is not int or not max(start, cell[3]) <= stamp <= _MAX:
                raise ValueError('publication clock')
            cell[0], cell[1], cell[2], cell[3] = serial, start, n, stamp
            return stamp

    def open(self, serial, start, n):
        """Open from the independently received work header, before polling."""
        _header(serial, start, n, self._capacity)
        stamp = now()
        if (serial <= self._opened or start < self._read_start or
                type(stamp) is not int or not max(start, self._read_time) <= stamp <= _MAX):
            raise ValueError('old group or invalid reader clock')
        self._opened, self._read_start, self._read_time = serial, start, stamp
        return _Ticket(self, serial, start, n)


class _Ticket:
    __slots__ = ('_owner', '_serial', '_start', '_attempts')

    def __init__(self, owner, serial, start, n):
        self._owner, self._serial, self._start = owner, serial, start
        self._attempts = bytearray(n)

    def probe(self, index):
        """Two nonblocking attempts at most, with at most one success per index."""
        owner, attempts = self._owner, self._attempts
        if (self._serial != owner._opened or type(index) is not int or
                not 0 <= index < len(attempts) or attempts[index] >= 2):
            return None
        attempts[index] += 1
        if not owner._lock.acquire(False):
            return None
        try:
            cell = owner._cell
            if (cell[0] != self._serial or cell[1] != self._start or
                    cell[2] != len(attempts)):
                return None
            published, value = cell[3], cell[4 + index]
        finally:
            owner._lock.release()
        attempts[index] = 2
        stamp = now()
        if type(stamp) is not int or not owner._read_time <= stamp <= _MAX:
            return None
        owner._read_time = stamp
        if not self._start <= published <= stamp < self._start + LIMIT:
            return None
        left, right = value >> 6, value & 63
        if 1 <= left <= 63 and right:
            return left, right
        return None
