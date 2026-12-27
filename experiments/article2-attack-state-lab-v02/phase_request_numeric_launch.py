"""Start a local numerical group without serializing its header.

One trusted writer and one reader; only one group in flight. Opening the
next group requires the caller's independent completion acknowledgement.
No scores, observations or task identities are sent by this channel.
"""
from phase_request_delivery_pair import _header


class NumericLaunch:
    def __init__(self, ctx):
        self._data = ctx.RawArray('Q',3)
        self._wake = ctx.Semaphore(0)
        self._last = self._stamp = self._awaiting = 0

    def send(self, serial, start, n):
        _header(serial,start,n,4096)
        if self._awaiting or serial<=self._last or start<self._stamp:
            raise ValueError('pending or stale header')
        self._data[0],self._data[1],self._data[2] = serial,start,n
        self._last,self._stamp,self._awaiting = serial,start,serial
        self._wake.release()

    def acknowledge(self, serial):
        if type(serial) is not int or not self._awaiting or serial!=self._awaiting:
            raise ValueError('unmatched completion')
        self._awaiting = 0

    def receive(self, expected, timeout=30):
        if type(expected) is not int or expected<=0:
            raise ValueError('invalid serial')
        if not self._wake.acquire(timeout=timeout):
            raise TimeoutError('missing group start')
        group,start,n = self._data
        _header(group,start,n,4096)
        if group!=expected or group<=self._last or start<self._stamp:
            raise ValueError('group order or clock')
        self._last,self._stamp = group,start
        return group,start,n
