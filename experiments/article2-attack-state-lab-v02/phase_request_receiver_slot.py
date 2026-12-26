"""Prepare actual receiver-side destinations without blocking the data path.

One private, single-publication slot per scheduled group. The payload
consumer must first verify the independent service header. The pending
selection is not a decision. A missed probe is final for this group.
"""
from threading import Lock
from time import perf_counter_ns
from typing import NamedTuple

from phase_request_history import ALL, LIMIT


class Group(NamedTuple):
    stream: int
    group: int
    offset: int
    count: int


class Selection(NamedTuple):
    masks: bytes
    targets: tuple
    prepared: int


def _valid(key):
    return (type(key) is Group and all(type(v) is int and v>=0 for v in key)
            and 1<=key.count<=4096)


class ReceiverSlot:
    """Caller owns the authenticated message source, schedule and clock."""

    def __init__(self, expected, buckets):
        if not _valid(expected) or len(buckets)!=ALL+1:
            raise ValueError('bad receiver schedule')
        self.expected = expected
        self._buckets = buckets
        self._guard = Lock()
        self._ready = None
        self._closed = False

    def publish(self, key, masks, *, clock=perf_counter_ns):
        if (not _valid(key) or key!=self.expected or type(masks) is not bytes
                or len(masks)!=key.count or not 1<=min(masks)<=max(masks)<=ALL):
            raise ValueError('bad forecast binding or masks')
        targets = tuple(self._buckets[m] for m in masks)
        with self._guard:
            if self._ready is not None:
                raise ValueError('duplicate forecast')
            self._ready = Selection(masks,targets,clock())
            return self._ready

    def consume(self, header, started, *, clock=perf_counter_ns):
        # Called by the single reader after independently checking the header.
        if self._closed:
            raise ValueError('already sampled')
        self._closed = True
        if not _valid(header) or header!=self.expected or type(started) is not int:
            return None
        if not self._guard.acquire(False):
            return None
        try:
            row = self._ready
        finally:
            self._guard.release()
        if row is not None and 0<=started<=row.prepared<=clock()<started+LIMIT:
            return row
        return None
