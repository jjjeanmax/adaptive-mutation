"""Passive per-generation receipt timer with local admission invalidation.

The dispatcher must call admit BEFORE forwarding each request. consumer
and producer must share this instance. Never infer a normal task or
authorization from a pause. Each new generation gets a fresh instance.
"""
from threading import Lock
from time import perf_counter_ns

WAIT = 200_000_000
EXPIRY = 250_000_000


class AdmissionWatch:
    def __init__(self, clock=perf_counter_ns):
        self._lock = Lock()
        self._clock = clock
        self._last = -1
        self._usable = True
        self._token = None
        self._pending = None
        self._pause = None
        self._received = False

    def _time(self):
        now = self._clock()
        if type(now) is not int or now < max(0, self._last):
            self._usable = False
        else:
            self._last = now
        return now

    def invalidate(self):
        with self._lock:
            self._usable = False
            self._pause = self._pending = self._token = None

    def admit(self):
        with self._lock:
            self._admission = self._time()
            self._pending = self._pause = None
            self._received = False
            self._token = object() if self._usable else None
            return self._token

    def received(self, token, observed):
        """Use only the original local completion stamp for the age limit."""
        with self._lock:
            now = self._time()
            if (not self._usable or token is None or token is not self._token
                    or self._received):
                return None
            self._received = True
            if type(observed) is not int or not self._admission <= observed <= now:
                self._usable = False
                return None
            if now+WAIT >= observed+EXPIRY:
                return None
            self._pending = now+WAIT, observed+EXPIRY
            return now+WAIT

    def poll(self, token, *, available):
        """A missing comparison at the due instant withholds this observation."""
        with self._lock:
            now = self._time()
            if not self._usable or token is not self._token or self._pending is None:
                return None
            target,limit = self._pending
            if now < target:
                return None
            self._pending = None
            if available is not True or now >= limit:
                return None
            self._pause = now,limit
            return now

    def current(self):
        with self._lock:
            now = self._time()
            if self._usable and self._pause and now < self._pause[1]:
                return self._pause[0]
            return None
