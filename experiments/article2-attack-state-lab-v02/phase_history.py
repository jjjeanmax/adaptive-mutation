"""Passive temporal consistency checks for one session/task pair per stream."""
from phase_schedule import Estimate, UNKNOWN
from phase_monitor import Monitor, Receiver, code, require

HISTORY = ('sustained', 'echo', 'linked')


class Evidence:
    """Filter already issued 'both' codes, without moving any receipt to a later tick."""
    def __init__(self, mode):
        if mode not in HISTORY:
            raise ValueError('invalid history mode')
        self.mode = mode
        self.past = {}

    def apply(self, ids, tick, current, onset, support5, responses, *, available, final):
        require(type(tick) is int and type(available) is bool and type(final) is bool
                and all(type(x) is int and x in range(7) for x in (current, onset))
                and type(support5) is int and -1 <= support5 <= 1_000_000
                and (current == UNKNOWN or support5 >= 0))
        last, prior = self.past.get(ids, (None, ()))
        if last != tick - 1:
            prior = ()
        if not available or support5 < 0:
            self.past.pop(ids, None)
            return list(responses)
        window = prior + ((current, onset, support5),)
        if final:
            self.past.pop(ids, None)
        else:
            self.past[ids] = tick, window[-2:]

        if self.mode == 'echo':
            conflict = support5 >= 10_000 and any(p >= support5 for _, _, p in prior)
        else:
            conflict = len(window) == 3 and all(p >= 9_000 for _, _, p in window)
        confirm = (self.mode == 'linked' and 5 in (current, onset)
                   and all(x in (5, UNKNOWN) and y in (5, UNKNOWN) for x, y, _ in window)
                   and any(x == 5 for x, _, _ in window)
                   and any(y == 5 for _, y, _ in window))
        out = []
        for start, q, reason in responses:
            if q == 4 and conflict:
                out.append(Estimate(start, UNKNOWN, 'competing'))
            elif q == UNKNOWN and reason == 'uncertain' and confirm:
                out.append(Estimate(start, 5, 'observed'))
            else:
                out.append(Estimate(start, q, reason))
        return out


class HistoryMonitor(Monitor):
    """Same input contract as Monitor. The base monitor owns sequencing and gaps."""
    def __init__(self, mode):
        self.evidence = Evidence(mode)
        super().__init__('both')

    def issue(self, row, ids, tick, status, answer, other, confidence, final):
        msg = super().issue(row, ids, tick, status, answer, other, confidence, final)
        support = round(answer.probabilities[5] * 1_000_000) if answer.probabilities else -1
        replies = self.evidence.apply(ids, tick, code(answer.possible), code(other),
                                      support, msg['responses'], final=final,
                                      available=all(row['sources'].values()))
        return dict(msg, mode=self.evidence.mode, responses=[list(r) for r in replies])


class HistoryReceiver(Receiver):
    """Keep the original validation of deadlines, gaps and 'competing' messages."""
    def __init__(self, mode):
        require(mode in HISTORY)
        super().__init__('cautious')
        self.mode = mode

    def receive(self, msg, received_ns):
        require(type(msg) is dict and msg.get('mode') == self.mode)
        # Reuse the frozen receiver's wire grammar without changing its mode list.
        adapter = Receiver('cautious')
        adapter.entries = self.entries
        return adapter.receive(dict(msg, mode='cautious'), received_ns)
