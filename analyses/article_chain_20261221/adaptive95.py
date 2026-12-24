"""Passive per-scope estimator over responses delivered by measure95.

Experimental only. A single status is returned on each update. No reference
phase, future response, object, service name or scenario is an argument.
"""
from dataclasses import dataclass

STEP = 50_000_000
FIRST = 200_000_000
DUE = 250_000_000
ALL = tuple(range(6))


@dataclass(frozen=True)
class Decision:
    request_ns: int
    receipt_ns: int
    possible: tuple
    reason: str


class Adaptive:
    """One optional extra observation, never retrospective replacement."""
    def __init__(self):
        self._active = {}

    def close(self, key):
        self._active.pop(key, None)

    def update(self, key, cut, receipt, current, interval, *, available=True, final=False):
        if not (type(key) is tuple and len(key)==2 and all(type(k) is str and k.strip() for k in key)
                and type(cut) is int and type(receipt) is int and receipt >= cut
                and all(type(v) is int and 0 <= v <= 6 for v in (current,interval))
                and type(available) is bool and type(final) is bool):
            raise ValueError('invalid passive response')
        last, previous, pending = self._active.get(key,(FIRST-STEP,0,None))
        if cut != last + STEP or receipt < previous:
            raise ValueError('missing or out-of-order status')
        request = pending if pending is not None else cut
        possible = ALL
        next_pending = None
        if not available:
            reason = 'missing_source'
        elif receipt > request+DUE:
            reason = 'overdue'
        elif pending is not None:
            reason = 'uncertain' if current==6 else 'refreshed'
            possible = ALL if current==6 else (current,)
        elif (cut-FIRST) % (4*STEP):
            reason = 'between_requests'
        elif current != 6 and current == interval:
            possible, reason = (current,), 'immediate'
        elif final:
            reason = 'no_followup'
        else:
            next_pending, reason = cut, 'pending'
        if final:
            self.close(key)
        else:
            self._active[key] = (cut,receipt,next_pending)
        return Decision(request,receipt,possible,reason)
