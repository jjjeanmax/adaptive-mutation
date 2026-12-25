"""One serialized producer and one executor on the same monotonic clock.

Use a separate mailbox per trusted channel, with fresh storage at restart.
The executor only samples at the entry event. A late result, a slot from an
earlier group, a busy writer or an invalid attempt leaves all possibilities.
No polling, waiting for the estimator, policy or actuation.
"""
from time import perf_counter_ns

from phase_request_local_entry import ALL, LIMIT, Invocation, valid


class SharedGroup:
    """One bounded group. The dispatcher waits for service completion
    before starting another group. Only the producer writes to storage.
    """
    def __init__(self, context, width):
        if type(width) is not int or not 1 <= width <= 4096:
            raise ValueError('invalid group capacity')
        self._data = context.RawArray('Q', width+5)
        self._lock = context.Lock()
        self._latest = 0

    def publish(self, generation, first, opened, issued, masks):
        if (type(masks) is not tuple or not 1 <= len(masks) <= len(self._data)-5 or
                any(type(x) is not int or not 0 <= x < (1<<64)
                    for x in (generation, first, opened, issued)) or
                generation <= self._latest or first == 0 or first+len(masks) > (1<<64) or
                not opened <= issued <= perf_counter_ns() or
                any(type(v) is not int or not 1 <= v <= ALL for v in masks)):
            raise ValueError('invalid or reused publication')
        self._latest = generation
        with self._lock:
            data = self._data
            data[0] = 0
            data[1:5] = first, opened, issued, len(masks)
            data[5:5+len(masks)] = masks
            data[0] = generation

    def sample(self, attempt, opened, started):
        # The group may be published after the entry event. Require the
        # decision to have been issued by entry and sample only once.
        if not self._lock.acquire(False):
            return 0
        try:
            d = self._data
            if (d[0] == attempt.generation and d[1]+attempt.call-1 == attempt.attempt
                    and d[2] == opened and opened <= d[3] <= started
                    and attempt.call <= d[4] <= len(d)-5):
                return d[4+attempt.call]
            return 0
        finally:
            self._lock.release()


class EntryReader:
    """One instance per executor. Each attempt is spent even on a miss."""
    def __init__(self, mailbox):
        self.mailbox = mailbox
        self._last = 0
        self._generation = 0

    def take(self, current, opened, started, *, live):
        if (not valid(current) or current.attempt <= self._last or
                current.generation < self._generation):
            return ALL, False
        self._last, self._generation = current.attempt, current.generation
        if (live is not True or type(opened) is not int or type(started) is not int
                or not 0 <= opened <= started < opened+LIMIT):
            return ALL, False
        value = self.mailbox.sample(current, opened, started)
        if not 1 <= value <= ALL or not started <= perf_counter_ns() < opened+LIMIT:
            return ALL, False
        return value, True
