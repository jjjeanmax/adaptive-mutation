"""Causal tempo features for ONE independently bound serial input stream.

All receipt release, recovery, task freshness and real deadlines stay outside
this module on the original clock. This object cannot authorize anything.
"""
from bisect import bisect_right
from collections import deque

from phase_request_ingress import ALL

STEP = 125_000_000


class Cadence:
    """Map strictly positive gaps separately from tied timestamps.

    Piecewise linear interpolation uses only the known prefix. For bounded
    episodes a new dispatcher is required before the 4097th distinct tick.
    """
    def __init__(self, *, fixed=False):
        if type(fixed) is not bool:
            raise ValueError('explicit mode')
        self.fixed = fixed
        self.ticks = []
        self.features = []
        self.gaps = deque(maxlen=32)

    def advance(self,tick):
        if type(tick) is not int or tick<0 or (self.ticks and tick<self.ticks[-1]):
            raise ValueError('clock order')
        if self.ticks and tick==self.ticks[-1]:
            return self.features[-1]
        if len(self.ticks)>=4096:
            raise ValueError('episode capacity')
        if self.ticks:
            gap = tick-self.ticks[-1]
            step = STEP
            if len(self.gaps)>=4 and not self.fixed:
                q = sorted(self.gaps)[(3*len(self.gaps)-1)//4]
                step = max(1,(gap*STEP+q//2)//q)
            self.gaps.append(gap)
            value = self.features[-1]+step
        else:
            value = tick
        if value>=2**60:
            raise ValueError('clock range')
        self.ticks.append(tick)
        self.features.append(value)
        return value

    def map(self,tick):
        if (type(tick) is not int or not self.ticks or tick<0 or tick>self.ticks[-1]):
            raise ValueError('unavailable mark')
        i = bisect_right(self.ticks,tick)-1
        if i<0:
            return tick
        left = self.features[i]
        offset = tick-self.ticks[i]
        if offset==0:
            return left
        return left+offset*(self.features[i+1]-left)//(self.ticks[i+1]-self.ticks[i])

    def translate(self,event):
        at,call,seen,notice,change,batch = event
        now = self.advance(at)
        if len(seen)!=len(batch):
            raise ValueError('receipt count')
        for s,b in zip(seen,batch):
            if (s.token!=b.token or s.after!=b.after or s.stamp!=b.received
                    or not 0<=b.returned<=b.received<at):
                raise ValueError('receipt order')
        if notice is not None:
            if type(notice) is not tuple or len(notice)!=2 or not 0<=notice[0]<=notice[1]<at:
                raise ValueError('notice')
            notice = tuple(self.map(t) for t in notice)
        if change is not None:
            if not 0<=change.ended<=change.received<at:
                raise ValueError('change')
            change = change._replace(ended=self.map(change.ended),received=self.map(change.received))
        return (now,call,tuple(s._replace(stamp=self.map(s.stamp)) for s in seen),
                notice,change,tuple(r._replace(returned=self.map(r.returned),
                                               received=self.map(r.received)) for r in batch))


class Paced:
    """Run after validating original timestamps and per-task ownership."""
    def __init__(self,core,*,fixed=False):
        self.core = core
        self.clock = Cadence(fixed=fixed)
        self.disabled = False

    def issue(self,event,*,subtype=None):
        if self.disabled:
            return ALL
        try:
            view = self.clock.translate(event)
            mask = self.core.issue(view,subtype=subtype)
            self.disabled = self.core.disabled
            if type(mask) is not int or not 1<=mask<=ALL:
                self.disabled = True
        except (ValueError,TypeError,AttributeError,OverflowError):
            self.disabled = True
        return ALL if self.disabled else mask

    def finish(self,token,*,authorizations=None,ordinary=None):
        if self.disabled:
            return False
        ok = self.core.finish(token,authorizations=authorizations,ordinary=ordinary)
        self.disabled = self.core.disabled or not ok
        return ok
