"""Fixed result slot for one trusted local numerical worker, one job in flight.

This channel is separate from the phase forecast. The checksum detects accidental
corruption and does not authenticate the result. A broken stream must be retired.
"""
from struct import Struct
from time import perf_counter_ns as now
from zlib import crc32

from phase_request_early_receipt import ReadyWorker, SPIN_NS, valid

# Always the same width, including the zero-padded controls.
# serial, pos, start, arrived, probe, received, use, end, ready, value,
# issued, mask, chosen, hit, attempts, spent, words, polling start, fallback
_DATA = Struct('<19Q')
_CRC = Struct('<I')


class TimedDispatch(ReadyWorker):
    """Same bound and fallback as 268A. Observe the existing polling budget."""

    def receive(self, expected, pos):
        if not (valid(expected) and valid(pos) and expected == self._seen + 1):
            raise ValueError('out of order')
        self.fallback = 0
        self.poll_start = now()
        deadline = self.poll_start + SPIN_NS
        while not self._ready.acquire(False):
            if now() >= deadline:
                self.fallback = 1
                if not self._ready.acquire(timeout=12):
                    raise TimeoutError('no numerical job')
                break
        serial, offset, start = self._data[:]
        stamp = now()
        if serial != expected or offset != pos or not 0 < start <= stamp:
            raise ValueError('wrong numerical job')
        self._seen = serial
        self._free.release()
        return start, stamp


class ReturnSlot:
    def __init__(self, ctx):
        self._data = ctx.RawArray('B', _DATA.size + _CRC.size)
        self._empty = ctx.Semaphore(1)
        self._ready = ctx.Semaphore(0)
        self._sent = self._seen = 0

    def send(self, values, poll_start, fallback):
        if (len(values) != 17 or type(values[0]) is not int or values[0] != self._sent + 1
                or not valid(poll_start) or type(fallback) is not int or fallback not in (0, 1)):
            raise ValueError('invalid result or sequence')
        if not self._empty.acquire(False):
            raise RuntimeError('unread result')
        _DATA.pack_into(self._data, 0, *values, poll_start, fallback)
        _CRC.pack_into(self._data, _DATA.size, crc32(memoryview(self._data)[:_DATA.size]))
        self._sent = values[0]
        self._ready.release()

    def receive(self, serial, pos, start, expected, timeout):
        if (not valid(serial) or serial != self._seen + 1 or not valid(pos)
                or not valid(start) or not valid(expected)):
            raise ValueError('invalid expected result')
        if not self._ready.acquire(timeout=timeout):
            raise TimeoutError('no numerical result')
        if _CRC.unpack_from(self._data, _DATA.size)[0] != crc32(memoryview(self._data)[:_DATA.size]):
            raise ValueError('corrupt result')
        fields = _DATA.unpack_from(self._data)
        poll_start, fallback = fields[-2:]
        arrived, ready = fields[3], fields[8]
        if (fields[:3] != (serial, pos, start) or fields[9] != expected
                or not start <= arrived <= ready <= now()
                or not 0 < poll_start <= arrived or fallback > 1
                or fallback and arrived - poll_start < SPIN_NS):
            raise ValueError('wrong result, order or clock')
        self._seen = serial
        self._empty.release()
        return fields[:17], poll_start, fallback
