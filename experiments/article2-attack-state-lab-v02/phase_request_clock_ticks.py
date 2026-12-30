"""Online discrete-time resumption, given causal delivery order within clock ticks."""
from phase_request_anonymous import _fork
from phase_request_renewal import Renewal, Decision, choose


def discrete(samples, age, *, zeros):
    """Smoothed event probability in a tick, conditional on survival to its start."""
    if type(age) is not int or age < 0 or type(zeros) is not bool:
        raise ValueError("invalid tick or mode")
    if any(type(x) is not int or x < 0 for x in samples):
        raise ValueError("invalid gap")
    if (age == 0 and not zeros) or sum(zeros or x>0 for x in samples) < 8:
        return None
    return 2*sum(x==age for x in samples)+1, 2*(sum(x>=age for x in samples)+1)


class TickClock(Renewal):
    """Shadow discrete clock against the continuous and no-time controls."""
    def __init__(self, model, sources, size=2, *, tick=1_000_000):
        if type(tick) is not int or tick < 2:
            raise ValueError("tick must be a positive whole length, at least two")
        self.tick = tick
        super().__init__(model, sources, size)

    def issue_at(self, stamp, verb, op):
        native = super().issue_at(stamp, verb, op, units=(1,self.tick))
        result = [native[0],native[2],native[5]]
        if self.block or len(self.base)!=2 or any(t is None for t in self.last):
            return (*result,*(native[0],)*3)
        masks = [_fork(stream).issue(n, verb, op) for stream,n
                 in zip(self.base, self.numbers, strict=True)]
        odds = [tuple(src.estimate(h,op) for h in self.suffix) for src in self.sources]
        for offset, zeros in ((0,False),(0,True),(self.tick//2,True)):
            def clock(t):
                return (t+offset)//self.tick
            rates = [discrete([clock(end)-clock(start) for start,end,_ in sample],
                              clock(stamp)-clock(last),zeros=zeros)
                     for sample,last in zip(self.samples,self.last,strict=True)]
            if None in rates:
                result.append(native[0])
            else:
                lane = choose(rates,odds)
                result.append(Decision(masks[0]|masks[1] if lane is None else masks[lane],lane))
        return tuple(result)
