"""Passive retirement from Python object lifetime, not a phase label.

The actual queue input must stay strongly reachable while any work for it
can still occur. Copies of the numeric value violate this requirement.
"""
from queue import SimpleQueue
from time import perf_counter_ns
from weakref import ref


class Lifetime:
    """Subscribe before publication. One consumer timestamps removal."""
    def __init__(self):
        self._refs = {}
        self._inbox = SimpleQueue()
        self.stamps = {}

    def subscribe(self, key, payload):
        if key in self._refs or key in self.stamps:
            raise ValueError('reused subscription')
        post = self._inbox.put
        # The callback must not capture payload or the receiver.
        self._refs[key] = ref(payload, lambda _: post((key, 'released')))

    def signal(self, key, kind):
        if kind not in ('root', 'empty'):
            raise ValueError('not a queue control')
        self._inbox.put((key, kind))

    def apply(self, timeout=10, clock=perf_counter_ns):
        key, kind = self._inbox.get(timeout=timeout)
        if key not in self._refs or (key, kind) in self.stamps:
            return False
        # Controls can arrive after the actual payload has disappeared.
        if kind == 'released':
            if self._refs[key]() is not None:
                raise RuntimeError('live payload')
            self._refs[key] = None
        self.stamps[key, kind] = clock()
        return True

    def subscribed(self, key):
        return self._refs.get(key) is not None
