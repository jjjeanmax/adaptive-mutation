"""Passive correlation of a completed internal call with a service registration.

The forecast is made only at registration of a formed response. No access
decision is authorized. The result is a hypothesis, not proof of ownership.
"""
from functools import lru_cache

from phase_request_handler_history import WIDTH, COUNT, UNKNOWN, FORWARD, READ_REMOTE
from phase_request_two_lines import apply, GAP


class CompletionWindow:
    """Bounded state. Never borrow a late notice for an earlier forecast."""
    def __init__(self):
        self.last = self.start = self.first = self.done = -1
        self.method = None
        self.invalid = False

    def _time(self, at):
        if type(at) is not int or at<0 or at<self.last:
            self.invalid = True
            raise ValueError('non-monotone observation')
        self.last = at

    def notice(self,at,method):
        """Internal call method, or None for a reported return transfer."""
        self._time(at)
        if self.start < 0 or at<=self.start or at-self.start>GAP:
            self.invalid = True
        if method is None:
            if self.first<0 or self.done>=0 or at<=self.first:
                self.invalid = True
            self.done = at
        elif method in ('GET','POST') and self.first<0 and self.done<0:
            self.first,self.method = at,method
        else:
            self.invalid = True

    def register(self,at,method):
        self._time(at)
        out = self.method if (not self.invalid and self.start>=0 and
            self.start<self.first<self.done<at<=self.start+GAP) else None
        alone = self.method if (not self.invalid and self.start>=0 and
            self.start<self.first<at<=self.start+GAP) else None
        self.invalid = self.start==at
        self.start,self.first,self.done,self.method = at,-1,-1,None
        return evidence(method,out),evidence(method,alone),out


def evidence(verb, internal):
    if verb == internal:
        if verb=='GET':
            return READ_REMOTE
        if verb=='POST':
            return FORWARD
    return UNKNOWN


@lru_cache(maxsize=8192)
def projected(x,kind):
    if x is None:
        return None
    if type(kind) is not int or kind not in (FORWARD,READ_REMOTE) or len(x)!=WIDTH:
        raise ValueError('invalid class')
    start = WIDTH-5*COUNT
    if x[start:start+COUNT] != (1,)+(0,)*(COUNT-1):
        raise ValueError('cannot replace an observed class')
    return x[:start]+tuple(int(i==kind) for i in range(COUNT))+x[start+COUNT:]


def variants(model,pairs,kind,candidates,original):
    """Reuse the same earlier histories. Never commit imputed classes to them."""
    if len(candidates)!=3 or type(original) is not int or not 1<=original<=63:
        raise ValueError('invalid inputs')
    seen = {UNKNOWN:original}
    if kind==UNKNOWN:
        for alt in candidates:
            if type(alt) is not int or alt not in (UNKNOWN,FORWARD,READ_REMOTE):
                raise ValueError('invalid substitute class')
            if alt not in seen:
                changed = {tuple(projected(x,alt) for x in pair) for pair in pairs}
                seen[alt] = apply(model.evidence(changed,alt),81)
    masks = tuple(seen.get(x,original) for x in candidates)
    return masks+(masks[0] | (original&1),)
