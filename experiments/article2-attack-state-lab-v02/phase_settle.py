"""Passive task-local check of a return to routine activity or a collection signal."""
from phase_monitor import code, require
from phase_recheck import RecheckMonitor, RecheckReceiver
from phase_schedule import Estimate, UNKNOWN

MODES = ('return0', 'settle5', 'watch5')


class CollectionEvidence:
    """Refine the confirm response on the same tick, using at most two prior rows."""
    def __init__(self, mode):
        require(mode in MODES)
        self.mode = mode
        self.entries = {}

    def apply(self, ids, tick, current, onset, p5, responses, *, available, final):
        require(type(tick) is int and type(available) is bool and type(final) is bool
                and all(type(x) is int and x in range(7) for x in (current, onset))
                and type(p5) is int and -1 <= p5 <= 1_000_000 and (current == UNKNOWN or p5 >= 0))
        last, prior = self.entries.get(ids, (tick-1, ()))
        require(last+1 == tick)
        window = prior + ((current, onset, p5),) if available and p5 >= 0 else ()
        if final or not available:
            self.entries.pop(ids, None)
        else:
            self.entries[ids] = tick, window[-2:]
        out = list(responses)
        if len(window) < 3:
            return out

        disputed = (self.mode != 'settle5' and onset == UNKNOWN
                    and min(row[2] for row in window) >= 50_000)
        recent = window[1:]
        known = {value for x, y, _ in recent for value in (x, y) if value != UNKNOWN}
        settled = (self.mode != 'return0' and known == {5}
                   and min(row[2] for row in recent) >= 500_000)
        for i, (start, q, reason) in enumerate(out):
            if disputed and q == 0 and reason == 'observed':
                out[i] = Estimate(start, UNKNOWN, 'competing')
            elif settled and tick-start == 2 and q == UNKNOWN and reason == 'uncertain':
                out[i] = Estimate(start, 5, 'observed')
        return out


class CollectionMonitor(RecheckMonitor):
    def __init__(self, mode='watch5'):
        super().__init__('confirm')
        self.collection = CollectionEvidence(mode)

    def issue(self, row, ids, tick, status, answer, other, confidence, final):
        msg = super().issue(row, ids, tick, status, answer, other, confidence, final)
        p5 = round(answer.probabilities[5] * 1_000_000) if answer.probabilities else -1
        replies = self.collection.apply(ids, tick, code(answer.possible), code(other), p5,
                                        msg['responses'], available=all(row['sources'].values()),
                                        final=final)
        return dict(msg, mode=self.collection.mode, responses=[list(r) for r in replies])


class CollectionReceiver(RecheckReceiver):
    def __init__(self, mode='watch5'):
        require(mode in MODES)
        super().__init__('confirm')
        self.mode = mode
