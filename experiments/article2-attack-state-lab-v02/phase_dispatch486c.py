"""Passive two-input transport for a single sequential assignment.

Only observed operation classes reach the worker. Complete the dispatch
by a one-way marker. The reader samples the published tuple once, without
polling. The diagnostic replay can inspect the publication after shutdown.
"""
from queue import SimpleQueue
from threading import Thread
from time import perf_counter_ns as now
from phase_delivery486 import Observer
from phase_request_graph402 import _check_op, _check_code


class Slot:
    def __init__(self):
        self.published = None
        self.taken = False

    def snapshot(self):
        if self.taken:
            raise ValueError('reused read slot')
        self.taken = True
        start = now()
        record = self.published
        return start, record, now()


class Lane:
    """Binding is by object identity and ordinal, never by a clock or role."""
    def __init__(self, models):
        self.observer = Observer(*models)
        self.rank = 0
        self.awaiting = False
        self.seen = {}
        self.late = 0
        self.duplicate = 0

    def receive(self, i, channel, op):
        _check_op(op)
        if type(i) is not int or i < 0 or channel not in ('main', 'source'):
            raise ValueError('bad input')
        if i < self.rank:
            self.late += 1
            return
        if i != self.rank or self.awaiting:
            raise ValueError('concurrent or reordered input')
        if self.seen:
            if any(k != op for k, _ in self.seen.values()):
                raise ValueError('mismatched operation')
            if channel in self.seen:
                self.duplicate += 1
                return
        self.seen[channel] = (op, now())

    def publish(self, i, slot):
        if self.awaiting or type(i) is not int or i != self.rank or slot.published is not None:
            raise ValueError('out-of-order dispatch')
        primary, t = self.seen.get('main', (None, 0))
        backup, u = self.seen.get('source', (None, 0))
        start = now()
        main, merged, split = self.observer.issue(i, primary, backup)
        conservative = (split[1] | split[2]) if not primary else split[1]
        masks = main + merged + split + (conservative,)
        # Write timestamp is a lower bound. The snapshot time at the
        # service is used for the end-to-end criterion.
        slot.published = (t, u, start, masks, now())
        self.seen.clear()
        self.rank += 1
        self.awaiting = True

    def finish(self, i, code):
        if not self.awaiting or type(i) is not int or i != self.rank - 1:
            raise ValueError('unpaired completion')
        _check_code(code)
        self.observer.finish(code)
        self.awaiting = False


class Dispatcher:
    """Single FIFO in the local process, with independent upstream producers
    modelled by separate input envelopes. No fault independence is assumed.
    """
    def __init__(self, models):
        self.models = models
        self.queue = SimpleQueue()
        self.worker = Thread(target=self._run, daemon=True)
        self.fault = None
        self.late = self.duplicates = 0

    def _run(self):
        lanes = {}
        try:
            while True:
                job = self.queue.get()
                if job is None:
                    if any(s.awaiting or s.seen for s in lanes.values()):
                        raise ValueError('unclosed dispatch')
                    self.late = sum(s.late for s in lanes.values())
                    self.duplicates = sum(s.duplicate for s in lanes.values())
                    return
                owner, method, args = job
                if owner not in lanes:
                    lanes[owner] = Lane(self.models)
                method(lanes[owner], *args)
        except BaseException as exc:
            self.fault = exc

    def submit(self, owner, method, *args):
        if type(owner) is not object or method not in (Lane.receive, Lane.publish, Lane.finish):
            raise ValueError('unbound input')
        self.queue.put((owner, method, args))

    def __enter__(self):
        self.worker.start()
        return self

    def __exit__(self, *exc):
        self.queue.put(None)
        self.worker.join(10)
        if self.worker.is_alive():
            raise TimeoutError('dispatch timeout')
        if self.fault is not None:
            raise self.fault
