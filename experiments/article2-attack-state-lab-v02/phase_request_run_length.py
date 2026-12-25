"""Passive diagnostic for the frozen recurrence estimator.

Length counts only the current call and earlier *closed* timestamp groups
on its registered lineage. No outcome, phase reference or clock duration is
an input. The original prediction remains accessible for paired comparisons.
"""
from collections import defaultdict
from typing import NamedTuple

from phase_request_history import ALL
from phase_request_recurrence import Receiver
from phase_request_series import advance


class Run(NamedTuple):
    method: str = ''
    length: int = 0

    def append(self, item):
        verb = item.query.method
        return Run(verb, self.length + 1 if verb == self.method else 1)


FRESH = frozenset((Run(),))


class Observation(NamedTuple):
    original: int = ALL
    longest: int = 0

    def widened(self, limits):
        """One limit per active phase. No new singleton or discarded hypothesis."""
        if (type(limits) is not tuple or len(limits) != 5 or
                not all(type(n) is int and n > 0 for n in limits)):
            raise ValueError('five positive length limits required')
        mask = self.original
        if type(mask) is not int or not 1 <= mask <= ALL:
            raise ValueError('invalid phase set')
        if mask == 1 or mask.bit_count() != 1:
            return mask
        phase = mask.bit_length() - 1
        if self.longest < limits[phase-1]:
            return mask
        return mask | 1 | ((mask << 1) & ALL)


class Observer(Receiver):
    """Use 161's validation, group ordering, key retirement and predictions."""

    def __init__(self, base, model):
        super().__init__(base, model)
        self.runs = {}

    def _stop(self):
        self.runs.clear()
        return super()._stop()

    def begin(self, tick, calls, *, complete):
        observations = super().begin(tick, calls, complete=complete)
        if not self.valid:
            return (Observation(),) * len(observations)
        return tuple(Observation(mask, max(run.append(call).length
                                          for run in self.runs.get(call.query.before, FRESH)))
                     for call, mask in zip(calls, observations, strict=True))

    def finish(self, links):
        pending = self.pending
        if not super().finish(links):
            return False
        # The parent has already proved that continuations form disjoint chains.
        calls = {x.query.request:x for x in pending}
        groups, targets = defaultdict(list), set()
        for link in links:
            call = calls[link.request]
            key = call.query.before
            groups[key].append((call, link))
            if link.after != key:
                targets.add(link.after)
        for key in groups.keys() - targets:
            runs = self.runs.pop(key, FRESH)
            while key in groups:
                step = advance(runs, tuple(groups[key]))
                if step is None:
                    return self._stop()
                after, runs = step
                if after == key:
                    break
                key = after
            self.runs[key] = runs
        return True
