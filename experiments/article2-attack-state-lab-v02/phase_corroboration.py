"""Passive per-task checks on the final two channels of an unresolved request."""
from phase_access import AccessMonitor
from phase_history import HistoryReceiver
from phase_monitor import code, require
from phase_schedule import Estimate, UNKNOWN

MODES = ('concordant', 'repeated', 'latest', 'extended')


class Corroboration:
    def __init__(self, mode):
        require(mode in MODES)
        self.mode = mode
        self.entries = {}

    def apply(self, ids, tick, current, onset, p5, responses, *, available, final):
        require(type(tick) is int and type(available) is bool and type(final) is bool
                and all(type(v) is int and v in range(7) for v in (current,onset))
                and type(p5) is int and -1 <= p5 <= 1_000_000 and (current == UNKNOWN or p5 >= 0))
        last, prior = self.entries.get(ids,(tick-1,()))
        require(last+1 == tick)
        window = prior + ((current,onset,p5),) if available and p5 >= 0 else ()
        if final or not available:
            self.entries.pop(ids,None)
        else:
            self.entries[ids] = tick,window[-2:]
        out = list(responses)
        if len(window) < 3:
            return out
        candidate = onset if current == UNKNOWN else current
        if candidate not in (3,4,5):
            return out
        if any(v not in (UNKNOWN,candidate) for x,y,_ in window for v in (x,y)):
            return out
        if candidate == 4 and min(v for _,_,v in window) >= 9000:
            return out
        earlier = any(candidate in (x,y) for x,y,_ in prior)
        if self.mode == 'concordant':
            accept = current == onset
        elif self.mode == 'repeated':
            accept = current == candidate and (onset == candidate or earlier)
        elif self.mode == 'latest':
            accept = current == candidate
        else:
            accept = current == candidate or earlier
        if accept:
            for j,(request,q,why) in enumerate(out):
                if tick-request == 2 and q == UNKNOWN and why == 'uncertain':
                    out[j] = Estimate(request,candidate,'observed')
        return out


class CorroboratedMonitor(AccessMonitor):
    def __init__(self, mode='repeated'):
        self.corroboration = Corroboration(mode)
        super().__init__('access')

    def issue(self, row, ids, tick, status, answer, other, confidence, final):
        msg = super().issue(row,ids,tick,status,answer,other,confidence,final)
        p5 = round(answer.probabilities[5] * 1_000_000) if answer.probabilities else -1
        replies = self.corroboration.apply(ids,tick,code(answer.possible),code(other),p5,
                                          msg['responses'],available=all(row['sources'].values()),
                                          final=final)
        return dict(msg, mode=self.corroboration.mode, responses=[list(r) for r in replies])


class CorroboratedReceiver(HistoryReceiver):
    def __init__(self, mode='repeated'):
        require(mode in MODES)
        super().__init__('sustained')
        self.mode = mode
