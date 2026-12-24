"""Passive uncertainty on competing signals. Never infer q5 from a weak score."""
from phase_early import Early
from phase_schedule import Estimate, UNKNOWN

MODES = ('cautious','repeat','slope')
THRESHOLD = 10_000


class Competing:
    """Bounded confirmation with the same absolute horizon as the original request."""
    def __init__(self,mode):
        if mode not in MODES:
            raise ValueError('invalid comparison')
        self.mode = mode
        self.base = Early('both')
        self.previous = {}

    def update(self,key,tick,current,onset,confidence,*,support5,final=False,available=True):
        if type(support5) is not int or not -1<=support5<=1_000_000 or current==4 and support5<0:
            raise ValueError('invalid support')
        initial = self.base.update(key,tick,current,onset,confidence,final=final,available=available)
        last,pending = self.previous.get(key,(-1,()))
        out,waiting = [],[]
        for start in pending:
            if not available:
                out.append(Estimate(start,UNKNOWN,'missing_source'))
            elif current==4 and support5<THRESHOLD:
                out.append(Estimate(start,4,'observed'))
            else:
                out.append(Estimate(start,UNKNOWN,'uncertain'))
        for row in initial:
            if row.code!=4 or support5<THRESHOLD or self.mode=='slope' and last>=support5:
                out.append(row)
            elif self.mode=='repeat' and tick-row.request<2 and not final:
                waiting.append(row.request)
            else:
                out.append(Estimate(row.request,UNKNOWN,'competing'))
        if final or not available:
            self.previous.pop(key,None)
        else:
            self.previous[key] = support5,tuple(waiting)
        return sorted(out,key=lambda item:item.request)
