"""Passive diagnostic for a missing object, never authority to change a service.

Use one Observer with a serialized, authenticated (session, task, version)
stream. Only the coordinator may attest a closure and match a second service.
Service equality is NOT a trust-zone label. Always retain the original mask.
"""
from collections import Counter, defaultdict
from typing import NamedTuple

from phase_request_history import key
from phase_request_isolated import Isolated
from phase_request_repair import Hint
from phase_request_series import Intake


class Closed(NamedTuple):
    scope: tuple
    tick: int
    request: str
    before: str
    after: str
    success: bool
    # Distinct id attested by both the forwarding and receiving service.
    peer: str | None = None


class Support(NamedTuple):
    eligible: bool = False
    posts: bool = False
    paired: bool = False
    uninterrupted: bool = False


class Estimate(NamedTuple):
    checked: int
    conditional: int
    support: Support


class Counts(NamedTuple):
    service: int
    posts: int = 0
    paired: int = 0
    uninterrupted: int = 0


def describe(field):
    q = field.query if type(field) is Intake else field
    return q.request, q.before, field.service, q.method


class History:
    """Only call after the base stream has accepted the respective operation."""

    def __init__(self, scope):
        self.scope = scope
        self.rows = {}
        self.used = set()

    def support(self, field, choice):
        if (type(field) is not Hint or field.method != 'POST' or not choice.question
                or choice.yes == choice.no or 16 not in (choice.yes, choice.no)):
            return Support()
        row = self.rows.get(field.before)
        if row is None or row.service != field.service:
            return Support(True)
        return Support(True, row.posts >= 2, row.paired >= 2, row.uninterrupted >= 2)

    def batch_support(self, fields, choices):
        owners = Counter(describe(f)[1] for f in fields)
        return tuple(self.support(f, c) if owners[describe(f)[1]] == 1 else Support()
                     for f, c in zip(fields, choices, strict=True))

    def commit(self, tick, fields, links, observations):
        # The base has already rejected repeated requests, cycles and forks.
        after = {x.request: x.after for x in links}
        groups = defaultdict(list)
        moved = set()
        for field in fields:
            request, before, service, method = describe(field)
            dest = after[request]
            if dest != before:
                moved.add(dest)
            groups[before].append((request, dest, service, method))

        peer_count = Counter(obs.peer for obs in observations.values()
                             if type(obs) is Closed and key(obs.peer)) if type(observations) is dict else {}
        pending = {}
        for before, group in groups.items():
            row = self.rows.pop(before, None)
            # Do not impose an arbitrary order within a simultaneous lineage.
            if len(group) != 1 or before in moved:
                continue
            request, dest, service, method = group[0]
            if dest != before and dest in groups:
                continue
            if row is None or row.service != service:
                row = Counts(service)
            obs = observations.get(request) if type(observations) is dict else None
            good = (type(obs) is Closed and type(obs.scope) is tuple
                    and len(obs.scope) == 3 and type(obs.scope[2]) is int
                    and type(obs.tick) is int and obs.success is True
                    and (obs.scope, obs.tick, obs.request, obs.before, obs.after)
                    == (self.scope, tick, request, before, dest))
            post = good and method == 'POST'
            paired = (post and key(obs.peer) and obs.peer != request
                      and peer_count[obs.peer] == 1 and obs.peer not in self.used)
            if paired:
                self.used.add(obs.peer)
            pending[dest] = Counts(service, min(2, row.posts + post),
                                   min(2, row.paired + paired),
                                   min(2, row.uninterrupted + paired) if post else 0)
        self.rows.update(pending)


class Observer:
    """begin -> issue -> close. Prior evidence is immutable during issue."""

    def __init__(self, scope, *models, uncertainty=0):
        self.base = Isolated(scope, *models, uncertainty=uncertainty)
        self.history = History(scope)
        self.batch = None
        self.support = ()

    @property
    def valid(self):
        return self.base.valid

    def begin(self, tick, fields, *, complete):
        choices = self.base.begin(tick, fields, complete=complete)
        if self.valid:
            self.batch = tick, fields
            self.support = self.history.batch_support(fields, choices)
        return choices

    def issue(self, cutoff, replies, *, trusted=False):
        masks = self.base.issue(cutoff, replies, trusted=trusted)
        if not self.valid:
            return tuple(Estimate(m, m, Support()) for m in masks)
        return tuple(Estimate(m, 16 if s.paired else m, s)
                     for m, s in zip(masks, self.support, strict=True))

    def close(self, links, at, observations):
        if not self.base.close(links, at):
            return False
        tick, fields = self.batch
        self.batch, self.support = None, ()
        self.history.commit(tick, fields, links, observations)
        return True
