"""One checked copy of an immutable group for a serial numerical reader.

Same local trust and barrier model as PairDelivery. Single reader and writer,
one active group. The consumer must still check the age at each actual use.
"""
from phase_request_delivery_pair import PairDelivery, LIMIT, now, _MAX, _header


class GroupDelivery(PairDelivery):
    def open_group(self, serial, start, n):
        _header(serial,start,n,self._capacity)
        stamp = now()
        if (serial<=self._opened or start<self._read_start or type(stamp) is not int
                or not max(start,self._read_time)<=stamp<=_MAX):
            raise ValueError('old group or invalid reader clock')
        self._opened, self._read_start, self._read_time = serial,start,stamp
        return _Group(self,serial,start,n)


class _Group:
    __slots__ = ('_owner','_serial','_start','_attempts','_sealed')

    def __init__(self, owner, serial, start, n):
        self._owner, self._serial, self._start = owner,serial,start
        self._attempts = bytearray(n)
        self._sealed = False

    def probe_group(self, index):
        """Up to two nonblocking attempts at each position, one successful receipt."""
        owner, attempts = self._owner,self._attempts
        if (self._sealed or self._serial!=owner._opened or type(index) is not int
                or not 0<=index<len(attempts) or attempts[index]>=2):
            return None
        attempts[index] += 1
        if not owner._lock.acquire(False):
            return None
        try:
            cell = owner._cell
            if (cell[0]!=self._serial or cell[1]!=self._start or cell[2]!=len(attempts)):
                return None
            self._sealed = True
            publication = cell[3]
            words = cell[4:4+len(attempts)]
        finally:
            owner._lock.release()
        result = []
        for word in words:
            left, right = word>>6, word&63
            if not (1<=left<=63 and right):
                return None
            result.append((left,right))
        stamp = now()
        if (type(stamp) is not int or not owner._read_time<=stamp<=_MAX
                or not self._start<=publication<=stamp<self._start+LIMIT):
            return None
        owner._read_time = stamp
        return tuple(result)
