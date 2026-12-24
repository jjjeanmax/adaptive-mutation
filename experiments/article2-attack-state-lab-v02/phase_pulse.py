"""Passive task-local check of recently delivered events, with no reference labels."""
from phase_monitor import STEP, code, require
from phase_recheck import RecheckMonitor, RecheckReceiver
from phase_schedule import Estimate, UNKNOWN

MODES = ('dispute', 'prompt', 'pulse')
MS = 1_000_000


def token(e):
    if e['source'] == 'flow':
        return 'F'
    if e['source'] == 'http' and e['status'] == 200:
        return {'GET': 'G', 'POST': 'P'}.get(e['method'], '-')
    return '-'


class ReadHistory:
    """Only received events. Re-sort within 220 ms on late arrivals, never backfill replies."""
    def __init__(self):
        self.entries = {}

    def update(self, ids, tick, events, *, final, available):
        now = tick * STEP
        prior, history = self.entries.get(ids, (tick-1, []))
        require(tick == prior+1)
        if not available:
            self.entries.pop(ids, None)
            return None
        recent = [row for row in history + list(events) if row[0] >= now-220*MS]
        recent.sort(key=lambda row: row[0])
        if final:
            self.entries.pop(ids, None)
        else:
            self.entries[ids] = tick, recent
        last_post = last_hit = None
        for i, (stamp, kind) in enumerate(recent):
            if kind == 'P':
                last_post = stamp
            if (kind == 'G' and i >= 2 and stamp >= now-200*MS
                    and recent[i-1][1] == 'F' and recent[i-2][1] == 'G'
                    and stamp-recent[i-2][0] <= 3*MS
                    and (last_post is None or stamp-last_post > 20*MS)):
                last_hit = stamp
        return None if last_hit is None else now-last_hit


class ReadDecision:
    """At most two earlier requests can still be in the underlying queue."""
    def __init__(self, mode):
        require(mode in MODES)
        self.mode = mode
        self.entries = {}

    def apply(self, ids, tick, current, onset, p5, responses, age, *, final, available):
        require(type(tick) is int and type(final) is bool and type(available) is bool
                and all(type(x) is int and x in range(7) for x in (current, onset))
                and type(p5) is int and -1 <= p5 <= 1_000_000
                and (age is None or type(age) is int and age >= 0))
        pending = set(self.entries.get(ids, ()))
        accept = available and age is not None
        dispute = (self.mode != 'prompt' and accept and age <= 200*MS
                   and onset == UNKNOWN and p5 >= 50_000)
        out = []
        answered = False
        for start, q, why in responses:
            if start in pending:
                pending.remove(start)
                continue
            answered |= start == tick
            if dispute and why == 'observed' and q in (0, 4):
                out.append(Estimate(start, UNKNOWN, 'competing'))
            else:
                out.append(Estimate(start, q, why))
        if (self.mode != 'dispute' and accept and not final and not answered
                and age <= 100*MS and {current, onset} <= {5, UNKNOWN} and p5 >= 500_000):
            out.append(Estimate(tick, 5, 'observed'))
            pending.add(tick)
        require(not pending or (not final and available and min(pending) > tick-2))
        if pending:
            self.entries[ids] = pending
        else:
            self.entries.pop(ids, None)
        return out


class PulseMonitor(RecheckMonitor):
    def __init__(self, mode='pulse'):
        super().__init__('confirm')
        self.history112 = ReadHistory()
        self.decision = ReadDecision(mode)

    def issue(self, row, ids, tick, status, answer, other, confidence, final):
        msg = super().issue(row, ids, tick, status, answer, other, confidence, final)
        flags = dict(final=final, available=all(row['sources'].values()))
        batch = [(e['occurred_ns'], token(e)) for e in row['events']]
        age = self.history112.update(ids, tick, batch, **flags)
        p = round(answer.probabilities[5]*1_000_000) if answer.probabilities else -1
        replies = self.decision.apply(ids, tick, code(answer.possible), code(other), p,
                                      msg['responses'], age, **flags)
        return dict(msg, mode=self.decision.mode, responses=[list(r) for r in replies])


class PulseReceiver(RecheckReceiver):
    def __init__(self, mode='pulse'):
        require(mode in MODES)
        super().__init__('confirm')
        self.mode = mode
