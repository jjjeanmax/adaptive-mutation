"""Passive estimates from the visible subsequence of a trusted request stream.

'bound' keeps the set from phase_request_recovery. The additional fields
are statistical forecasts, not certificates. Never use a completion from
this group while estimating the group. One receiver per trusted namespace.
"""
from collections import Counter
from typing import NamedTuple

import phase_request_series as series
from phase_request_history import ALL
from phase_request_recovery import Receiver as Conservative
from phase_request_series_boundary import History


class Estimate(NamedTuple):
    bound: int = ALL
    visible: int = ALL
    stable: int = ALL


class Window(NamedTuple):
    # The prefix precedes both retained calls. Neither identifier is a feature.
    prefix: History = History()
    last: tuple = ()

    def append(self, item):
        if item.service is None:
            return self
        if len(self.last) < 2:
            return Window(self.prefix, (*self.last, item))
        return Window(self.prefix.append(self.last[0]), (self.last[1], item))

    def infer(self, model, item, count, omit=None):
        state = self.prefix
        for index, previous in enumerate(self.last):
            if index != omit:
                state = state.append(previous)
            elif (previous.service == item.service and
                  previous.query.resource == item.query.resource):
                count -= 1
        return model.infer(state.append(item), count > 0)


FRESH = frozenset((Window(),))


class Receiver(Conservative):
    """Report the original bound, a visible forecast, and its deletion check."""

    def __init__(self, original, model):
        super().__init__(original, model)
        self.windows = {}
        self.counts = {}

    def _stop(self):
        self.windows.clear()
        self.counts.clear()
        return super()._stop()

    def begin(self, tick, calls, *, complete):
        values = super().begin(tick, calls, complete=complete)
        if not self.valid:
            return (Estimate(),) * len(values)
        return values

    def _estimate(self, item):
        if item.query.request in self.missing:
            return Estimate()
        bound = super()._estimate(item)
        if bound.bit_count() == 1:
            return Estimate(bound, bound, bound)
        name = item.query.before
        histories = self.windows.get(name, FRESH)
        count = self.counts.get(name, {}).get((item.service, item.query.resource), 0)
        candidate = 0
        for window in histories:
            candidate |= window.infer(self.fitted, item, count)
            if candidate.bit_count() != 1 or not candidate & bound:
                return Estimate(bound, bound, bound)
        for window in histories:
            if len(window.last) < 2 or any(
                window.infer(self.fitted, item, count, omit) != candidate
                for omit in (0, 1)
            ):
                return Estimate(bound, candidate, bound)
        return Estimate(bound, candidate, candidate)

    def finish(self, links):
        pending, missing = self.pending, self.missing.copy()
        if not super().finish(links):
            return False
        calls = {c.query.request: c for c in pending}
        groups, targets = {}, set()
        for link in links:
            call = calls[link.request]
            name = call.query.before
            if link.request in missing:
                # Missing fields are ignored in the visible history only.
                # A trusted key change carried by this row must still apply.
                call = call._replace(service=None)
            groups.setdefault(name, []).append((call, link))
            if link.after != name:
                targets.add(link.after)
        for name in groups.keys() - targets:
            windows = self.windows.pop(name, FRESH)
            counts = self.counts.pop(name, Counter())
            while name in groups:
                group = groups[name]
                step = series.advance(windows, tuple(group))
                if step is None:
                    return self._stop()
                counts.update((c.service, c.query.resource)
                              for c, _ in group if c.service is not None)
                after, windows = step
                if after == name:
                    break
                name = after
            self.windows[name], self.counts[name] = windows, counts
        return True
