"""Passive task-specific phase bounds under failures of whole source groups.

A source supplies a set guaranteed to contain truth if that group is
healthy. A probability, an uncalibrated classifier or a missing grant does
not supply such a guarantee. Group membership and freshness must be
established at the source. Conflicting copies never give extra votes.
"""
from typing import NamedTuple
from phase_approval_scope import Binding, Observation, _call, _basis
from phase_invocation import ALL, DUE_NS, time_ok, valid


class Restriction(NamedTuple):
    binding: Binding
    origin: str
    observed: int
    arrived: int
    expires: int
    possible: tuple


class Bound(NamedTuple):
    possible: tuple = ALL
    groups: int = 0
    reason: str = 'no_support'


def _bound(b):
    return (type(b) is Binding and _basis(b.basis) and _call(b.call)
            and b.call[:2] == b.basis.document[:2]
            and time_ok(b.opened) and b.basis.at < b.opened)


class SourceBounds:
    """One pre-registered group map, one cut. No accumulation across calls.

    Every restriction used must hold for the current phase through its
    expiry. The actual instantaneous execution binding must be confirmed.
    These are independent assumptions, not estimated by this class.
    """
    def __init__(self, groups, budget=1):
        if not (type(groups) is dict and 0 < len(groups) <= 64
                and all(map(valid, groups)) and all(map(valid, groups.values()))
                and type(budget) is int and 0 <= budget <= len(set(groups.values()))):
            raise ValueError('origin map or failure budget')
        self.groups = dict(groups)
        self.budget = budget

    def current(self, owner, at, reports, *, complete):
        if not (complete is True and type(owner) is Observation and _bound(owner.binding)
                and time_ok(at) and time_ok(owner.at) and owner.at == at
                and owner.binding.opened <= at and type(reports) is tuple
                and len(reports) <= 128):
            return Bound(reason='unverified_scope')
        sets = {}
        for record in reports:
            if not (type(record) is Restriction and time_ok(record.arrived)):
                return Bound(reason='invalid_record')
            if record.arrived >= at:
                continue
            if not _bound(record.binding):
                return Bound(reason='invalid_record')
            if record.binding != owner.binding:
                continue
            if not (valid(record.origin) and record.origin in self.groups
                    and all(map(time_ok,(record.observed,record.expires)))
                    and record.binding.opened <= record.observed <= record.arrived
                    and record.observed < record.expires <= record.observed + DUE_NS
                    and type(record.possible) is tuple and 0 < len(record.possible) <= 6
                    and all(type(q) is int and q in ALL for q in record.possible)
                    and tuple(sorted(set(record.possible))) == record.possible):
                return Bound(reason='invalid_record')
            if at >= record.expires:
                continue
            group = self.groups[record.origin]
            sets.setdefault(group, set(ALL)).intersection_update(record.possible)
        if not sets:
            return Bound()
        allowed = tuple(q for q in ALL if sum(q not in s for s in sets.values()) <= self.budget)
        if not allowed:
            return Bound(ALL, len(sets), 'inconsistent_assumptions')
        return Bound(allowed, len(sets), 'compatible')

    def alongside(self, consumer, call, at, owner, reports, *, complete):
        """Keep the original estimate. Never narrow it with unsupported votes.

        A prediction and a set of independently justified possibilities are
        distinct products. Expose both even when their intersection is empty.
        """
        from phase_approval_scope import ScopedConsumer
        if type(consumer) is not ScopedConsumer:
            raise ValueError('scoped consumer required')
        original = consumer.current(call,at,owner,complete=complete)
        if not (_call(call) and _bound(consumer.binding) and consumer.binding.call == call
                and consumer.base.live == call):
            return original, Bound(reason='unverified_scope')
        return original, self.current(owner,at,reports,complete=complete)
