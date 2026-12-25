"""Passive 143C variant with optional totals for previous completion groups.

One serialized collector per scope. Use a fresh instance for each recording.
Advance once per strictly increasing observation tick before receive calls.
Feed only finalized reports, at most once per disjoint service window. The
caller owns the independent report source and its clock. A compromised source
with a plausible false total is not detected by membership checks alone.
"""
from collections import Counter, defaultdict, deque

from phase_request_history import HISTORY
from phase_request_observer import combine
from phase_request_ready import PreparedObserver, view
from phase_request_switch import Switches
from phase_request_total import Window, Total, reconcile, valid_window


def bucket(scope, at, width):
    start = (at // width) * width
    return Window(scope, start, start + width)


class CompletedGroups:
    """Track only the missing 2xx bit. Never infer a specific HTTP code.

    'state' is a dedicated 143C instance for use with phase_request_checked.receive.
    It has the same lifetime and binding checks as the standalone version.
    A new version is mandatory after advancing or finishing a group.
    """
    def __init__(self, model, extra, width, max_age=250_000_000):
        if not (type(width) is type(max_age) is int and width > 0 and max_age > 0):
            raise ValueError('positive nanosecond durations required')
        self.width = width
        self.max_age = max_age
        self.state = Switches(PreparedObserver(model, extra))
        self.known = defaultdict(dict)
        self.conflicts = set()
        self.slots = {}
        self.tick = -1
        self.started = False
        self.stats = Counter()

    def _stop(self):
        self.state.valid = False
        self.state.owner.valid = False
        self.state.version = self.state.owner._version = None
        return False

    def advance(self, tick, reports):
        """Install available totals before opening any invocation at this tick."""
        state = self.state
        owner = state.owner
        if not (state.valid and owner.valid and not self.started
                and not state.pending and not owner.pending
                and state.version is owner.version and state.version is not None
                and type(tick) is int and tick > self.tick and type(reports) is tuple):
            return self._stop()
        state.version = owner._version = None
        available = defaultdict(list)
        for total in reports:
            if not (type(total) is Total and valid_window(total.window)
                    and type(total.received) is int
                    and self.tick <= total.received < tick
                    and total.window.stop <= total.received
                    and total.received - total.window.stop < self.max_age):
                self.stats['unavailable'] += 1
                continue
            available[total.window].append(total)
        changes = {}
        for window, items in available.items():
            previous = self.known.pop(window, None)
            if previous is None:
                self.stats['unbound'] += 1
            elif len(items) != 1 or window in self.conflicts:
                self.stats['disputed'] += 1
            else:
                result = reconcile(window, previous, items[0], tick)
                self.stats[result.reason] += 1
                changes.update(result.updates)
            self.conflicts.discard(window)
        for window in list(self.known):
            if tick - window.stop >= self.max_age:
                del self.known[window]
                self.conflicts.discard(window)
                self.stats['expired'] += 1
        # The report can revise only positions still in the bounded history.
        # Binding.log contains directly observed symbols. It is never used to
        # infer missing symbols. Views are computed from PartialHistory.rows.
        if changes:
            self.stats['deduced'] += len(changes)
            self.stats['positive'] += sum(changes.values())
            for sid, slots in self.slots.items():
                rows = owner.partial.rows[sid]
                if len(rows) != len(slots):
                    return self._stop()
                changed = False
                for pos, (request, original) in enumerate(slots):
                    if request not in changes:
                        continue
                    if rows[pos] != original or original[2] is not None:
                        return self._stop()
                    rows[pos] = original[:2] + (int(not changes[request]),)
                    self.stats['applied'] += 1
                    changed = True
                if changed:
                    owner._views[sid] = view(owner.partial, tuple(rows),
                                             tuple(owner.transition.log[sid]), owner.limit)
        state.version = owner._version = object()
        self.started = True
        self.tick = tick
        return True

    def finish(self, tick, group, *, complete):
        """Commit after predictions for ALL requests of this tick are delivered."""
        state = self.state
        if not self.started or type(tick) is not int or tick != self.tick:
            return self._stop()
        services = state.pending.copy()
        if not state.finish(tick, group, complete=complete):
            return self._stop()
        for item, witness in group:
            q = item.query
            window = bucket(str(services[q.request]), tick, self.width)
            actual, _ = combine(item, witness, tick)
            if item.observed and not actual.observed:
                self.conflicts.add(window)
            ok = 200 <= actual.status < 300 if actual.observed else None
            self.known[window][q.request] = ok
            self.stats['missing'] += int(ok is None)
            slots = self.slots.pop(q.before, None)
            if slots is None:
                slots = deque(maxlen=HISTORY)
            symbol = (2 * int(q.method == 'POST'), q.resource,
                      int(not ok) if ok is not None else None)
            slots.append((q.request, symbol))
            self.slots[actual.after] = slots
        self.started = False
        return True
