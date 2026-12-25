"""Precompute an effect table for a single call, with an explicit training switch.

Caller verifies task and version freshness independently before any use.
No action is taken. Reading a field is not proof of intent or of influence.
"""
from typing import NamedTuple
from phase_first_row import ALL, DUE_NS, _assignment, _compile, _recipient, time_ok
from phase_handoff import _key


class Views(NamedTuple):
    used: tuple = ALL
    loaded: tuple = ALL
    shape: tuple = ALL


UNKNOWN = Views()


class LocalRow:
    """Single synchronous subscription, only the first effect is eligible."""
    def __init__(self, planned, executed, *, complete, exercise=False):
        self.table = None
        if not (complete is True and exercise is True and _assignment(planned)
                and _assignment(executed) and planned[:3] == executed[:3]):
            return
        self.key = planned.key
        self.available = max(planned.available, executed.available)
        self.table = _compile(planned.recipient)

    def first(self, key, start, observed, receiver, kind, loaded, used):
        table, self.table = self.table, None
        if (table is None or not _key(key) or key != self.key
                or not time_ok(start) or not time_ok(observed)
                or not self.available < start <= observed < start+DUE_NS
                or not _recipient(receiver) or type(kind) is not int
                or type(loaded) is not int or type(used) is not int
                or used not in (0,1,2,3) or used & loaded != used):
            return UNKNOWN
        direct = table.get((receiver, loaded, kind))
        actual = table.get((receiver, used, kind))
        if not direct or not actual:
            return UNKNOWN
        return Views(actual.full, direct.full, direct.shape)

    @staticmethod
    def delivered(view, start, at):
        return view if (type(view) is Views and time_ok(start) and time_ok(at)
                        and start <= at < start+DUE_NS) else UNKNOWN
