"""Passive expiry of a repeated classification when a local pattern breaks.

One monitor per verified observation stream. No assignment of a new phase
from elapsed time, number of groups, or evidence on an unrelated line.
"""
from phase_boundary import DELAY, LINK, STEP, UNKNOWN, rate
from phase_local_pause import LocalPause

NAMES = ('strict', 'broken', 'guarded')


def interruption(groups, end):
    """Distinguish a visibly incomplete new pair from silence alone."""
    if not groups:
        return False, False
    last = groups[-1]
    age = end - last[1]
    single = last[2] == 1
    history = groups[:-1] if single else groups
    if len(history) < 4 or any(g[2] != 2 for g in history[-4:]):
        return False, False
    if single:
        return age >= LINK, False
    return False, age >= max(LINK, (3 * rate(history[-8:]) + 3) // 4)


class PairBreak:
    """Return old, break-only and guarded codes on every observation cut."""
    def __init__(self):
        self.pause = LocalPause()
        self.previous = UNKNOWN

    def step(self, tick, events, frame, fresh, observed):
        _, strict, _ = self.pause.step(tick, events, frame, fresh, observed)
        previous = self.previous
        self.previous = fresh if observed else UNKNOWN
        same = (strict,) * 3
        if strict not in (1, 4) or strict != previous or frame is None:
            return same
        runs = [line.run() for line in self.pause.base.lanes]
        if len(runs[0]) == len(runs[1]):
            return same
        i = int(len(runs[1]) > len(runs[0]))
        if frame['parts'][i] is None:
            return same
        broken, silent = interruption(runs[i], tick * STEP - DELAY)
        return strict, UNKNOWN if broken else strict, UNKNOWN if broken or silent else strict
