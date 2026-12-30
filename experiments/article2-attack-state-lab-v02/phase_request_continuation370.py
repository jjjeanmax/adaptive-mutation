"""Event-driven interim phase estimates. No future operation, timeout or actor input.

Use once per synchronous job in a trusted process. A suspension means an
observed cooperative wait by that job, outside the transport. It is not
proof of what the client will actually do next. Never authorizes a request.
"""


class Continuation:
    __slots__ = ('_failed', '_inflight', '_ready')

    def __init__(self):
        self.reset()

    def reset(self):
        self._failed = False
        self._inflight = None
        self._ready = None

    def begin(self, operation, mask):
        if self._inflight is not None:
            raise ValueError('overlapping requests on one sequential job')
        if type(operation) is not str or operation not in ('G','D','C','O','H','J','R','X'):
            raise ValueError('unknown operation')
        if type(mask) is not int or not 1 <= mask <= 63:
            raise ValueError('invalid phase set')
        # A previous response may have been followed by another request,
        # with no intervening application wait.
        self._ready = None
        self._inflight = operation,mask

    def finish(self, status):
        if self._inflight is None:
            raise ValueError('response without a request')
        if status is not None and (type(status) is not int or
                                   not (status == 0 or 100 <= status <= 599)):
            raise ValueError('invalid response')
        op, mask = self._inflight
        self._inflight = None
        if op == 'O' and status == 200 and mask == 1 << 2:
            self._ready = self._failed
        # A first failed attempt counts even when the phase was ambiguous.
        self._failed = op == 'O' and status == 401

    def suspend(self):
        """Return optional narrow and guarded signals on the first suspension."""
        if self._inflight is not None:
            raise ValueError('application wait while transport is pending')
        failed,self._ready = self._ready,None
        if failed is None:
            return None,None
        return 1 << 3, (1 << 3 if failed else None)
