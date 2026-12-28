"""One in-flight phase message between two trusted local processes.

The producer owns serial allocation, no consumer or control ever reuses
a serial. One producer and one consumer only. A timeout ends this stream.
The guard detects accidental damage. It does not authenticate the sender.
"""
from struct import Struct
from time import perf_counter_ns

HEADER = Struct('<QQQQB')
MASK = (1 << 64)-1


def guard(serial, pos, start, issued, mask):
    return (serial + 3*pos + 5*start + 7*issued + 11*mask) & MASK


class SingleSlot:
    def __init__(self, ctx):
        self._data = ctx.RawArray('Q', 6)
        self._ready = ctx.Semaphore(0)
        self._empty = ctx.Semaphore(1)
        self._sent = 0
        self._seen = 0

    def send_bytes(self, packet):
        serial, pos, start, issued, mask = HEADER.unpack(packet)
        if serial <= self._sent or not pos or not 1<=mask<=63 or start>issued:
            raise ValueError('invalid phase publication')
        if not self._empty.acquire(False):
            raise RuntimeError('previous publication still in use')
        data = self._data
        data[0],data[1],data[2],data[3],data[4] = serial,pos,start,issued,mask
        data[5] = guard(serial,pos,start,issued,mask)
        self._sent = serial
        self._ready.release()

    def receive(self, expected, position, timeout_ns=10_000_000_000):
        if (type(expected) is not int or expected<=self._seen
                or type(position) is not int or position<=0
                or type(timeout_ns) is not int or timeout_ns<=0):
            raise ValueError('invalid receiver binding')
        end = perf_counter_ns()+timeout_ns
        while not self._ready.acquire(False):
            if perf_counter_ns()>=end:
                raise TimeoutError('no phase observation')
        serial,pos,start,issued,mask,stamp = self._data[:]
        received = perf_counter_ns()
        if (serial!=expected or pos!=position or not 1<=mask<=63 or
                not start<=issued<=received or stamp!=guard(serial,pos,start,issued,mask)):
            raise ValueError('inconsistent observation')
        self._seen = serial
        self._empty.release()
        return start, issued, mask, received
