# cython: language_level=3
"""Checked delivery for one trusted local publisher and one passive worker.

Construct wrappers after spawning their respective processes. The slot still
owns both semaphores and the sequence markers, including late audit reads.
"""
from time import perf_counter_ns

from phase_request_decision_counter import DecisionCounter
from phase_request_early_receipt import ReportSlot


ctypedef unsigned long long Word
cdef object TOP = 1 << 64


cdef inline bint valid(object value):
    return type(value) is int and 0 < value < TOP


cdef inline Word checksum(Word serial, Word pos, Word start, Word issued, Word mask) noexcept:
    # Same modulo-2**64 checksum as SingleSlot, not sender authentication.
    return serial + 3*pos + 5*start + 7*issued + 11*mask


cdef Word[::1] words(object slot):
    cdef Word[::1] data
    if type(slot) is not ReportSlot:
        raise TypeError('expected a checked report slot')
    data = slot._data
    if data.shape[0] != 6:
        raise ValueError('invalid report width')
    return data


cdef class Publisher:
    cdef object slot, acquire, release
    cdef Word[::1] data

    def __init__(self, slot):
        self.data = words(slot)
        self.slot = slot
        self.acquire = slot._empty.acquire
        self.release = slot._ready.release

    def publish(self, serial, pos, start, issued, mask):
        cdef Word number, offset, origin, stamp, bits
        if not (valid(serial) and serial > self.slot._sent and valid(pos) and valid(start)
                and valid(issued) and start <= issued and type(mask) is int and 1 <= mask <= 63):
            raise ValueError('invalid observation')
        number, offset, origin, stamp, bits = serial, pos, start, issued, mask
        if not self.acquire(False):
            raise RuntimeError('unread observation')
        self.data[0] = number
        self.data[1] = offset
        self.data[2] = origin
        self.data[3] = stamp
        self.data[4] = bits
        self.data[5] = checksum(number, offset, origin, stamp, bits)
        self.slot._sent = serial
        self.release()


cdef class Receiver:
    cdef object slot, acquire, release, counter
    cdef Word number, offset, origin
    cdef bint active
    cdef readonly object applied
    cdef readonly Word attempts, spent
    cdef Word[::1] data

    def __init__(self, slot, counter):
        if type(counter) is not DecisionCounter:
            raise TypeError('expected a decision counter')
        self.data = words(slot)
        self.slot = slot
        self.acquire = slot._ready.acquire
        self.release = slot._empty.release
        self.counter = counter

    def begin(self, serial, pos, start):
        if self.active:
            raise ValueError('previous task has no observation')
        if not (valid(serial) and serial > self.slot._seen and valid(pos)
                and type(start) is int and 0 <= start < TOP
                and serial == self.counter._serial + 1 and pos == self.counter._pos + 1
                and start >= self.counter._last):
            raise ValueError('invalid current task')
        self.number, self.offset, self.origin = serial, pos, start
        self.applied = None
        self.attempts = self.spent = 0
        self.active = True

    def observe(self, final):
        """Check non-blockingly. On a final miss the caller audits via slot.receive."""
        cdef Word begin, received, number, offset, start, issued, mask, stamp
        cdef bint hit
        if not self.active:
            raise ValueError('no active task')
        if type(final) is not bool:
            raise ValueError('missing final boundary marker')
        begin = perf_counter_ns()
        self.attempts += 1
        hit = self.acquire(False)
        if not hit:
            if not final:
                self.spent += <Word>perf_counter_ns() - begin
                return False
            issued, mask, received = self.origin, 63, 0
        else:
            number = self.data[0]
            offset = self.data[1]
            start = self.data[2]
            issued = self.data[3]
            mask = self.data[4]
            stamp = self.data[5]
            received = perf_counter_ns()
            if (number != self.number or offset != self.offset or start != self.origin
                    or not 1 <= mask <= 63 or not start <= issued <= received
                    or stamp != checksum(number, offset, start, issued, mask)):
                raise ValueError('wrong active task')
            self.slot._seen = number
            self.release()
        chosen, use, end = self.counter.record(self.number, self.offset, self.origin, mask, issued)
        self.applied = (begin, received, use, end, issued, mask, chosen, bool(hit))
        self.active = False
        self.spent += <Word>perf_counter_ns() - begin
        return True
