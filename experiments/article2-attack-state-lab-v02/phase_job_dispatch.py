"""Passive before-send forecast on a serial, scheduler-bound work stream.

Fresh instance per authenticated line. An enrolled job must own all its
calls, with no transfer, concurrent entry, delegation or missed boundaries.
A runtime return alone never certifies completion of external effects.
The consumer sees the registered predictions before forwarding. No access
to references, application arguments, client names or future results.
"""
from time import perf_counter_ns
from phase_task_last_writer import Receiver, Generation, Signal
from phase_lane_links import UNKNOWN


class JobDispatch:
    """Single owner. Only compare continuous and fresh histories in shadow mode."""

    def __init__(self, factory, *, clock=perf_counter_ns):
        self._factory, self._clock = factory, clock
        self._consumer = Receiver(clock=clock)
        self._continuous = factory()
        self._fresh = None
        self._generation = 0
        self._last = -1
        self._token = self._pending = self._leaving = None
        self._stored = None
        self._valid = True

    def _check(self, condition):
        if not self._valid or not condition:
            self._valid = False
            self._stored = None
            raise ValueError('incomplete or out-of-order serial history')

    def _time(self):
        v = self._clock()
        self._check(type(v) is int and v >= max(0,self._last))
        self._last = v
        return v

    def start(self, *, contained):
        self._check(contained is True and self._token is None)
        self._generation += 1
        self._token = Generation(0,0,self._generation)
        self._fresh = self._factory()
        self._check(self._fresh is not self._continuous)
        admitted = self._consumer.install(self._token, assured=True)
        self._check(admitted >= self._last)
        self._last = admitted
        return self._token,admitted

    def _active(self, token):
        self._check(token is not None and token is self._token and
                    self._leaving is None and self._consumer.retained(token))

    def admit(self, token, verb):
        self._active(token)
        self._check(self._pending is None and type(verb) is int and verb in (0,1))
        t = self._time()
        self._pending = t
        self._stored = None
        # The second set of predictions belongs to this job alone.
        pair = tuple(lane.call(t,verb,True) for lane in (self._continuous,self._fresh))
        self._check(all(type(v) is bytes and v for v in pair))
        self._stored = (token,t,pair)
        return t,self._time(),pair

    def returned(self, token, start, status):
        self._active(token)
        self._check(type(start) is int and start == self._pending and
                    type(status) is int and (status == 0 or 100 <= status <= 599))
        now = self._time()
        self._check(start < now)
        for lane in (self._continuous,self._fresh):
            lane.returned(now,start,status)
        self._pending = None
        return now

    def leaving(self, token):
        self._active(token)
        self._check(self._pending is None)
        self._leaving = self._time()
        self._stored = None
        return self._leaving

    def resumed(self, token):
        """Require observed control in caller after a normal synchronous return."""
        self._check(token is not None and token is self._token and self._leaving is not None)
        now = self._time()
        receipt = self._consumer.receive(Signal(token,now))
        self._check(receipt.state == 'withdrawn' and now <= receipt.received <= receipt.registered)
        self._last = receipt.registered
        self._token = self._fresh = self._leaving = None
        return now,receipt.registered,UNKNOWN

    def invalidate(self):
        self._valid = False
        self._stored = None
