"""One additional observation for a disputed q1, short task-local support for q5."""
from phase_corroboration import CorroboratedMonitor, CorroboratedReceiver
from phase_monitor import code, require
from phase_schedule import Estimate, UNKNOWN

MODES = ('renew1', 'trace5', 'confirm', 'weighted')


class Recheck:
    """Hold only q1 answers with a remaining tick. No future inputs or labels."""
    def __init__(self, mode):
        require(mode in MODES)
        self.mode = mode
        self.entries = {}

    def apply(self, ids, tick, current, onset, p5, responses, *, available, final):
        require(type(tick) is int and type(available) is bool and type(final) is bool
                and all(type(v) is int and v in range(7) for v in (current, onset))
                and type(p5) is int and -1 <= p5 <= 1_000_000 and (current == UNKNOWN or p5 >= 0))
        last, support, pending = self.entries.get(ids, (tick-1, None, ()))
        require(last+1 == tick)
        if not available or p5 < 0 or (support is not None and tick-support >= 10):
            support = None
        if available and current == onset == 5:
            support = tick

        ready, waiting = [], []
        for request in pending:
            if not available:
                ready.append(Estimate(request, UNKNOWN, 'missing_source'))
            elif current == 1:
                ready.append(Estimate(request, 1, 'observed'))
            else:
                ready.append(Estimate(request, UNKNOWN, 'uncertain'))

        same = 5 in (current,onset) and {current,onset} <= {5,UNKNOWN}
        high = self.mode == 'weighted' and current == onset == UNKNOWN and p5 >= 500_000
        for request,q,reason in responses:
            if (self.mode != 'trace5' and available and not final and q == 1 and onset != 1
                    and tick-request < 2):
                waiting.append(request)
            elif (self.mode != 'renew1' and tick-request == 2 and q == UNKNOWN
                  and reason == 'uncertain' and support is not None and (same or high)):
                ready.append(Estimate(request,5,'observed'))
            else:
                ready.append(Estimate(request,q,reason))
        if final or not available:
            self.entries.pop(ids,None)
        else:
            self.entries[ids] = tick, support, tuple(waiting)
        return sorted(ready,key=lambda v:v.request)


class RecheckMonitor(CorroboratedMonitor):
    def __init__(self, mode='confirm'):
        self.recheck = Recheck(mode)
        super().__init__('repeated')

    def issue(self, row, ids, tick, status, answer, other, confidence, final):
        msg = super().issue(row,ids,tick,status,answer,other,confidence,final)
        p5 = round(answer.probabilities[5] * 1_000_000) if answer.probabilities else -1
        replies = self.recheck.apply(ids,tick,code(answer.possible),code(other),p5,
                                     msg['responses'], final=final,
                                     available=all(row['sources'].values()))
        return dict(msg, mode=self.recheck.mode, responses=[list(r) for r in replies])


class RecheckReceiver(CorroboratedReceiver):
    def __init__(self, mode='confirm'):
        require(mode in MODES)
        super().__init__('repeated')
        self.mode = mode
