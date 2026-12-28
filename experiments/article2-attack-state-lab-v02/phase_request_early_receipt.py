"""One trusted in-flight numerical job, with a bounded wait for *work*.

The receiving worker never waits for a phase estimate while doing its job.
After the budget expires, use an ordinary blocking work notification.
"""
from time import perf_counter_ns as now
from phase_request_work_dispatch import WorkDispatch, WORK
from phase_request_operation_slot import OperationSlot
from phase_request_single_slot import guard

SPIN_NS = 250_000


def valid(value):
    return type(value) is int and 0 < value < 1 << 64


class ReadyWorker(WorkDispatch):
    def __init__(self, ctx, control):
        super().__init__(ctx, control)
        self._seen = 0

    def send_bytes(self, message):
        self.offer(*WORK.unpack(message))

    def offer(self, serial, pos, start):
        if not (valid(serial) and valid(pos) and valid(start) and serial == self._last + 1):
            raise ValueError('invalid command')
        if not self._free.acquire(False):
            raise RuntimeError('unread command')
        self._data[0], self._data[1], self._data[2] = serial, pos, start
        self._last = serial
        self._ready.release()

    def receive(self, expected, pos):
        if not (valid(expected) and valid(pos) and expected == self._seen + 1):
            raise ValueError('out of order')
        deadline = now() + SPIN_NS
        while not self._ready.acquire(False):
            if now() >= deadline:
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


class ReportSlot(OperationSlot):
    """Reuse the checked wire layout and the consumer's original integrity checks."""

    def publish(self, serial, pos, start, issued, mask):
        if not (valid(serial) and serial > self._sent and valid(pos) and valid(start)
                and valid(issued) and start <= issued and type(mask) is int and 1 <= mask <= 63):
            raise ValueError('invalid observation')
        if not self._empty.acquire(False):
            raise RuntimeError('unread observation')
        data = self._data
        data[0], data[1], data[2], data[3], data[4] = serial, pos, start, issued, mask
        data[5] = guard(serial, pos, start, issued, mask)
        self._sent = serial
        self._ready.release()


def parts(data):
    """Keep 512-byte boundaries, checking once more after the first quarter block."""
    if data.itemsize != 4 or len(data) < 256 or len(data) % 128:
        raise ValueError('expected complete blocks')
    return [data[:32], data[32:128], *(data[i:i+128] for i in range(128, len(data), 128))]
