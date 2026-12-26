"""Passive inference on registered requests with missing fields.

One observer per externally verified task version. A timestamp for a request
is not evidence of its purpose. Use earlier votes only if all orders agree,
the old validation window is still open, and cadence has not broken. This
observer does not authorize actions or observe phase labels.
"""
from typing import NamedTuple

from phase_request_corroboration import Observer as Previous
from phase_request_history import ALL


class Forecast(NamedTuple):
    base: int = ALL
    missing_only: int = ALL
    chosen: int = ALL


UNKNOWN = Forecast()


def stable(times, tick, margin):
    """Robust strict inequality with margin = 2 * bound on each timestamp."""
    if len(times) != 3:
        return False
    x, y, z = times
    gaps = (y-x, z-y, tick-z)
    return max(gaps)+margin < 2*(min(gaps)-margin)


class Observer(Previous):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.times = {}

    def _stop(self):
        self.times.clear()
        return super()._stop()

    def begin(self, tick, calls, *, complete):
        values = super().begin(tick, calls, complete=complete)
        if not self.valid:
            return (UNKNOWN,) * len(values)
        return values

    def _estimate(self, item):
        # The parent records only prior baseline votes, even if it would
        # sharpen a visible prediction. Keep that baseline intact here.
        value = super()._estimate(item)
        if item.query.request not in self.missing:
            return Forecast(value.base, value.base, value.base)
        times = self.times.get(item.query.before, ())
        held = value.chosen if stable(times, self.last, self.margin) else ALL
        return Forecast(value.base, value.chosen, held)

    def finish(self, links):
        pending = self.pending
        if not super().finish(links):
            return False
        # Parent validation guarantees disjoint linear chains. Equal stamps
        # carry multiplicity irrespective of any permissible within-group order.
        names = {item.query.request:item.query.before for item in pending}
        sizes, successors, targets = {}, {}, set()
        for link in links:
            name = names[link.request]
            sizes[name] = sizes.get(name, 0) + 1
            if name != link.after:
                successors[name] = link.after
                targets.add(link.after)
        for name in sizes.keys()-targets:
            times = self.times.pop(name, ())
            while name in sizes:
                times = (times + (self.last,)*sizes[name])[-3:]
                if name not in successors:
                    break
                name = successors[name]
            self.times[name] = times
        return True
