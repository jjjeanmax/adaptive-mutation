"""Bounded one-shot publication of passive group estimates on one host.

The owner allocates a fresh set of cells per stream, using a trusted
local schedule. There is one authenticated writer and one reader.
Read-side contention never waits or permits a second application.
"""
from struct import Struct

from phase_request_history import ALL

HEADER = Struct('>IIII')


class GroupDelivery:
    def __init__(self, context, sizes):
        # Flatten the complete schedule into lookup positions before timing.
        self._layout = {}
        total = 0
        for job,groups in enumerate(sizes):
            offset = 0
            for group,n in enumerate(groups):
                if type(n) is not int or not 1<=n<=4096:
                    raise ValueError('bad group size')
                self._layout[job,group] = (offset,n,total)
                total += HEADER.size+n+1
                offset += n
        if not total:
            raise ValueError('empty schedule')
        self._buffer = context.RawArray('B',total)
        self._lock = context.Lock()
        self._probed = set()

    def publish(self, packet):
        if type(packet) is not bytes or len(packet)<=HEADER.size:
            raise ValueError('invalid packet')
        job,group,offset,n = HEADER.unpack_from(packet)
        slot = self._layout.get((job,group))
        masks = packet[HEADER.size:]
        if (slot is None or slot[:2]!=(offset,n) or len(masks)!=n
                or not 1<=min(masks)<=max(masks)<=ALL):
            raise ValueError('invalid group or masks')
        pos = slot[2]
        with self._lock:
            if self._buffer[pos]:
                raise ValueError('duplicate publication')
            self._buffer[pos+1:pos+1+len(packet)] = packet
            self._buffer[pos] = 1

    def _copy(self, job, group, offset, n):
        slot = self._layout.get((job,group))
        if slot is None or slot[:2]!=(offset,n):
            return None
        pos = slot[2]
        if self._buffer[pos]!=1:
            return None
        packet = bytes(self._buffer[pos+1:pos+1+HEADER.size+n])
        if (HEADER.unpack_from(packet)!=(job,group,offset,n)
                or not 1<=min(packet[HEADER.size:])<=max(packet[HEADER.size:])<=ALL):
            return None
        return packet

    def probe(self, job, group, offset, n):
        if any(type(x) is not int for x in (job,group,offset,n)):
            return None
        key = job,group
        if key in self._probed or key not in self._layout:
            return None
        self._probed.add(key)
        if not self._lock.acquire(False):
            return None
        try:
            return self._copy(job,group,offset,n)
        finally:
            self._lock.release()

    def audit(self, job, group, offset, n):
        """For offline post-use checks only. No path to the live reader."""
        with self._lock:
            return self._copy(job,group,offset,n)
