"""Evaluate the range and its sensitivity only for a fully unresolved mask.

Output order: previous indexed forecast, last-group check, both checks.
Group validation, publication and timing stay outside model evidence.
"""
from phase_request_history import ALL, Query
from phase_request_indexed import Observer as Indexed, Hint
from phase_request_ranges import Reading, forecast
from phase_request_omission import Observer as Full, flags, omit


def reading(item, tick):
    if type(item) is Hint:
        return Reading(Query(item.request, item.before, None, item.method), item.service, tick)
    if hasattr(item, 'query'):
        return Reading(item.query, item.service, tick)
    return None


class Observer(Full):
    """Use exactly the existing history admission and closure procedures."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.wire = ()

    def _stop(self):
        self.wire = ()
        return super()._stop()

    def begin(self, tick, calls, *, complete):
        # The validator handles shape, epoch, stream identity and group width.
        # It invokes _estimate for validated entries and clears hints afterwards.
        result = Indexed.begin(self, tick, calls, complete=complete)
        if self.valid:
            self.wire = calls
        return result

    def _estimate(self, item):
        value = Indexed._estimate(self, item)[2]
        same = (value,)*3
        if value != ALL:
            return same
        req, name, _, _ = item.query
        recent = self.closed_groups.get(name, ())
        hidden = self.hidden.get(name)
        if not hidden or len(recent) < 2:
            return same
        row = reading(self.hints.get(req) if req in self.missing else item, self.last)
        if row is None:
            return same
        counts = self.counts.get(name, {})
        host, obj = row.service, row.query.resource
        if obj is not None and (host, obj) in counts:
            repeat = (True,)
        elif host in hidden or (obj is None and any(h == host for h, _ in counts)):
            repeat = (False, True)
        else:
            repeat = (False,)
        bit = forecast(self.backup, self.limits, self.range_paths[name], row, repeat)
        if bit == 1 or bit.bit_count() != 1:
            return same
        for index in (1, 0):
            past = omit(recent, index)
            options = flags(row, counts, self.gap_counts[name], recent[index])
            if not past or forecast(self.backup, self.limits, past, row, options) != bit:
                return same if index else (value, bit, value)
        return value, bit, bit

    def finish(self, links):
        if self.pending is not None:
            for normalized, original in zip(self.pending, self.wire, strict=True):
                self.readings[normalized.query.request] = reading(original, self.last)
        self.wire = ()
        return super().finish(links)
