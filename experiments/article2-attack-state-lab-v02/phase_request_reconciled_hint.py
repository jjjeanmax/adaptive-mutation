"""Passive task-scoped estimates with noisy equality hints and trusted closures.

A hint can be arbitrarily wrong. Method, service and linkage must be
trusted. A hidden object must be confirmed before the next group by the
executor. Authentication, scope and clocks are checked by the upstream
coordinator. Never use a phase label or a later outcome to revise an answer.
"""
from phase_request_conflict import ConflictHistory
from phase_request_frontier import Frontier
from phase_request_resilient import recent
from phase_request_restored import Stream as Base, ALL, Hint, Intake, identity


def alternatives(table, tick, hint):
    """Outcomes for every known object and the additional fresh class."""
    if type(table) is not Frontier or type(tick) is not int or tick <= table.after:
        return (ALL,)
    _, row = table.hosts.get(hint.service, table.hosts[None])
    method = hint.method == 'POST'
    values = set()
    for pair in row.values():
        rule = pair[method]
        aged = any(lo <= tick <= hi for lo, hi in rule.spans)
        values.add(rule.aged if aged else rule.fresh)
    return tuple(sorted(values)) or (ALL,)


def union(cases, guard, key):
    """Apply each q0 veto *before* taking the union over compatible objects."""
    raw = 0
    for value in cases:
        if type(value) is not int or not 1 <= value <= ALL:
            return (ALL,) * 3
        raw |= value
    if not raw:
        return (ALL,) * 3

    def gate(history):
        if 1 in cases and not history.last.get(key, (True, True))[1]:
            return ALL
        return raw
    return raw, gate(guard.any_conflict), gate(guard.explicit_conflict)


class Stream(Base):
    """One per task version. A failed closure terminates only this version."""

    def __init__(self, *models, refresh=True):
        super().__init__(*models)
        self.confirmed = ConflictHistory() if refresh else None
        self.cases = {}
        self.observed_bits = {}
        self.disagreements = 0

    def stop(self):
        if self.confirmed is not None:
            self.confirmed.stop()
        self.cases.clear()
        self.observed_bits.clear()
        return super().stop()

    def project(self, tick, field, name):
        if type(field) is not Hint:
            return super().project(tick, field, name)
        votes = alternatives(self.observer.tables.get(name), tick, field)
        self.cases[field.request] = votes
        return union(votes, self.guard, name)[0]

    def begin(self, tick, calls, *, complete):
        # Remove the unreliable bit from both model intake and closure checks.
        if type(calls) is tuple:
            for field in calls:
                if type(field) not in (Intake, Hint):
                    self.stop()
                    return ((ALL,) * 3,) * len(calls)
                if type(field) is Hint:
                    try:
                        identity(field)
                    except ValueError:
                        self.stop()
                        return ((ALL,) * 3,) * len(calls)
                    self.observed_bits[field.request] = field.repeated
            calls = tuple(x._replace(repeated=None) if type(x) is Hint else x for x in calls)
        basic = super().begin(tick, calls, complete=complete)
        if not self.valid:
            return basic
        guard = self.confirmed if self.confirmed is not None else self.guard
        result = []
        for field, (raw, _, _) in zip(calls, basic, strict=True):
            rid, name = identity(field)
            result.append(union(self.cases.get(rid, (raw,)), guard, name))
        return tuple(result)

    def finish(self, links):
        if not self.valid or self.batch is None:
            return self.stop()
        tick, calls = self.batch
        names, exact = [], []
        mismatches = 0
        for field in calls:
            rid, name = identity(field)
            names.append((rid, name))
            if type(field) is Hint:
                item = self.recovered.get(rid)
                try:
                    if (type(item) is not Intake or identity(item) != (rid, name)
                            or item.query.method != field.method or item.service != field.service):
                        return self.stop()
                except ValueError:
                    return self.stop()
                bit = self.observed_bits[rid]
                if bit is not None:
                    repeated = item.query.resource in recent(self.windows.get(name, ()), item.service)
                    mismatches += bit != repeated
                field = item
            exact.append(super().project(tick, field, name))
        # Base validates and commits closure links and the actual executor
        # records. A contradictory object in the audit ledger invalidates
        # the experiment, even if the display looked plausible.
        if not super().finish(links):
            return False
        if self.confirmed is not None:
            try:
                self.confirmed.begin(tuple(names), bytes(exact))
            except ValueError:
                return self.stop()
            if not self.confirmed.close(links, verified=True):
                return self.stop()
        self.disagreements += mismatches
        self.cases.clear()
        self.observed_bits.clear()
        return True
