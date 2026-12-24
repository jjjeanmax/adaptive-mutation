"""Passive per-task evidence for q1 expiry and repeated q2 support."""
from phase_history import HistoryMonitor, HistoryReceiver
from phase_monitor import code, require
from phase_schedule import Estimate, UNKNOWN, DUE, STEP

MODES = ('expire', 'access', 'renew')
LENGTH = 1 + DUE // STEP


class Support:
    def __init__(self, mode):
        require(mode in MODES)
        self.mode = mode
        self.entries = {}

    def apply(self, ids, tick, current, onset, support5, responses, *, available, final):
        require(type(tick) is int and type(available) is bool and type(final) is bool
                and all(type(x) is int and x in range(7) for x in (current, onset))
                and type(support5) is int and -1 <= support5 <= 1_000_000
                and (current == UNKNOWN or support5 >= 0))
        last, prior, waiting = self.entries.get(ids, (tick-1, (), ()))
        require(last+1 == tick)
        history = prior + ((current, onset),) if available and support5 >= 0 else ()
        ready = []
        pending = []
        for start in waiting:
            if not available:
                ready.append(Estimate(start, UNKNOWN, 'missing_source'))
            elif current == 1:
                ready.append(Estimate(start, 1, 'observed'))
            else:
                ready.append(Estimate(start, UNKNOWN, 'uncertain'))
        stale = len(history) == LENGTH and all(pair == (1, UNKNOWN) for pair in history)
        recent = history[-3:]
        consistent = (self.mode == 'access' and len(recent) == 3 and 2 in recent[-1]
                      and any(2 in pair for pair in recent[:-1])
                      and all(x in (2, UNKNOWN) for pair in recent for x in pair))
        for start, q, reason in responses:
            if self.mode == 'renew' and q == 1 and onset != 1 and tick-start < 2 and not final:
                pending.append(start)
            elif self.mode != 'renew' and q == 1 and stale:
                ready.append(Estimate(start, UNKNOWN, 'competing'))
            elif consistent and tick-start == 2 and q == UNKNOWN and reason == 'uncertain':
                ready.append(Estimate(start, 2, 'observed'))
            else:
                ready.append(Estimate(start, q, reason))
        if final or not available:
            self.entries.pop(ids, None)
        else:
            self.entries[ids] = tick, history[-(LENGTH-1):], tuple(pending)
        return sorted(ready, key=lambda x:x.request)


class AccessMonitor(HistoryMonitor):
    def __init__(self, mode='access'):
        self.support = Support(mode)
        super().__init__('sustained')

    def issue(self, row, ids, tick, status, answer, other, confidence, final):
        msg = super().issue(row, ids, tick, status, answer, other, confidence, final)
        support = round(answer.probabilities[5] * 1_000_000) if answer.probabilities else -1
        replies = self.support.apply(ids, tick, code(answer.possible), code(other), support,
                                     msg['responses'], final=final,
                                     available=all(row['sources'].values()))
        return dict(msg, mode=self.support.mode, responses=[list(r) for r in replies])


class AccessReceiver(HistoryReceiver):
    def __init__(self, mode='access'):
        require(mode in MODES)
        super().__init__('sustained')
        self.mode = mode
