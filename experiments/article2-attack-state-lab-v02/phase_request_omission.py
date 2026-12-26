"""Passive sensitivity check before filling a wholly unresolved phase set.

Leave out one of the two latest *closed timestamp groups* of this trusted
lineage, keeping the server's link itself. This is a statistical sensitivity
test, not a reconstruction of a missing task. No forecast confirms another.
"""
from collections import Counter
from typing import NamedTuple

from phase_request_gap_policy import Observer as Gap
from phase_request_history import ALL
from phase_request_ranges import START, advance, forecast


class Group(NamedTuple):
    # A timestamp may contain several successive server key rotations.
    before: frozenset
    batches: tuple

    def items(self):
        for batch in self.batches:
            for reading, _ in batch:
                yield reading


def omit(recent, index):
    """History without one group. An overflow has no unique interpretation."""
    states = recent[index].before
    for group in recent[index+1:]:
        for batch in group.batches:
            step = advance(states, batch)
            if step is None:
                return None
            _, states = step
    return states


def flags(row, counts, hidden, dropped):
    """Feasible recurrence after removal, without guessing a hidden identity."""
    host, obj = row.service, row.query.resource
    removed = Counter(r.query.resource for r in dropped.items() if r.service == host)
    if obj is not None and counts.get((host, obj), 0) > removed[obj]:
        return (True,)
    if hidden.get(host, 0) > removed[None]:
        return False, True
    if obj is None and any(h == host and n > removed[v] for (h, v), n in counts.items()):
        return False, True
    return (False,)


class Observer(Gap):
    """Return repeat, fill, last-group check and both single-deletion checks."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.closed_groups = {}
        self.gap_counts = {}

    def _stop(self):
        self.closed_groups.clear()
        self.gap_counts.clear()
        return super()._stop()

    def begin(self, tick, calls, *, complete):
        outputs = super().begin(tick, calls, complete=complete)
        if not self.valid:
            return ((ALL,)*4,) * len(outputs)
        result = []
        # All answers still see the state from the previous close.
        for item, values in zip(self.pending, outputs, strict=True):
            old, fill = values[2], values[6]
            if old == fill:
                result.append((old,)*4)
                continue
            req, name, _, _ = item.query
            recent = self.closed_groups.get(name, ())
            last = both = old
            if len(recent) == 2:
                row = self.readings[req]
                for index in (1, 0):
                    past = omit(recent, index)
                    if not past:
                        break
                    possible = flags(row, self.counts.get(name, {}),
                                     self.gap_counts[name], recent[index])
                    if forecast(self.backup, self.limits, past, row, possible) != fill:
                        break
                    if index:
                        last = fill
                    else:
                        both = fill
            result.append((old, fill, last, both))
        return tuple(result)

    def finish(self, links):
        # The parent validates all links and order before any history commit.
        readings = self.readings.copy()
        incoming = {item.query.before for item in self.pending or ()}
        before = {name: self.range_paths.get(name, START) for name in incoming}
        names = {item.query.request: item.query.before for item in self.pending or ()}
        if not super().finish(links):
            return False
        groups, next_name, targets = {}, {}, set()
        for link in links:
            old = names[link.request]
            groups.setdefault(old, []).append((readings[link.request], link))
            if old != link.after:
                next_name[old] = link.after
                targets.add(link.after)
        for start in groups.keys() - targets:
            name, batches = start, []
            while True:
                batches.append(tuple(groups[name]))
                if name not in next_name:
                    break
                name = next_name[name]
                if name not in groups:
                    break
            recent = self.closed_groups.pop(start, ())
            gaps = self.gap_counts.pop(start, Counter())
            if not self.range_paths.get(name):
                continue
            group = Group(before[start], tuple(batches))
            gaps.update(row.service for row in group.items() if row.query.resource is None)
            self.closed_groups[name] = (*recent[-1:], group)
            self.gap_counts[name] = gaps
        return True
