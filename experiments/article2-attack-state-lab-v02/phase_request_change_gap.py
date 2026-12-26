"""Directional alerts with an explicit continuity break. Passive estimates only."""
from phase_request_change import ChangeObserver, EMPTY, RULES, Estimate, Signal, infer
from phase_request_history import LIMIT

NAMES = (*RULES, 'spaced')


def spaced(history, previous, tick, mask):
    """Two singleton votes per side, allowing intervening inconclusive sets."""
    if mask.bit_count()!=1:
        return None
    samples = (*history, (tick, mask))
    certain = [i for i, (_, value) in enumerate(samples) if value.bit_count()==1]
    if len(certain)<4:
        return None
    a,b,c,d = certain[-4:]
    old = samples[a][1]
    if old==mask or samples[b][1]!=old or samples[c][1]!=mask:
        return None
    times, values = zip(*samples[a:], strict=True)
    cut = infer(values)[-1]
    if cut is None or cut[:2]!=(old, mask):
        return None
    return Signal(times[0], times[cut.left], times[cut.right], old, mask,
                  len(previous)<len(NAMES) or previous[-1]!=cut[:2])


class LocalChange(ChangeObserver):
    """Re-use validated closures. A reset erases support, never key retirement.

    The upstream owner reports a known unbound request with gap=True on
    the next group. It must not continue across an unverified key rotation.
    A pause is a rule for discarding evidence, not proof of task completion.
    """

    def __init__(self, *, expire=True):
        if type(expire) is not bool:
            raise ValueError('bad expiry policy')
        super().__init__()
        self.expire = expire

    def begin(self, tick, names, masks, *, complete, gap=False):
        if type(gap) is not bool:
            self.stop()
        if self.valid and type(tick) is int and type(names) is tuple:
            if gap:
                for name in self.state:
                    self.state[name] = (), EMPTY
            elif self.expire:
                for row in names:
                    if type(row) is tuple and len(row)==2 and type(row[1]) is str:
                        history, _ = self.state.get(row[1], ((),EMPTY))
                        if history and tick-history[-1][0]>=LIMIT:
                            self.state[row[1]] = (), EMPTY
        base = super().begin(tick, names, masks, complete=complete)
        if not self.valid:
            return (Estimate(signals=(None,)*len(NAMES)),)*len(base)
        out = []
        for (rid,name), item in zip(names, base, strict=True):
            history, previous = self.state.get(name, ((),EMPTY))
            extra = spaced(history, previous, tick, item.raw)
            # Direction is an additional message. Preserve the original
            # current phase set even if a candidate refinement exists.
            value = Estimate(item.raw, item.raw, item.conflict, (*item.signals, extra))
            self.pending[rid] = name,value
            out.append(value)
        return tuple(out)
