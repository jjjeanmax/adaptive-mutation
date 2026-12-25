"""One-to-one matching of prior approvals to observed operations.

A scope is one trusted parent, not an operator, role or time bin. This
provides a reference for joining independent observations. It never grants
permission or supplies a security phase. A closed batch can be scored only
after the provider has settled its timestamp uncertainty.
"""
from typing import NamedTuple

from phase_invocation import time_ok, valid


class Link(NamedTuple):
    basis: str | None
    reason: str


class Obligations:
    """Track all feasible unconsumed approvals in a complete parent prefix.

    Each use consumes exactly one distinct earlier approval. Outstanding
    counts can be known even when individual consumed identities cannot.
    No eligibility substitution, expiry or unobserved cancellation is
    assumed. Any break in that contract invalidates the epoch.
    """
    def __init__(self, scope):
        if not valid(scope):
            raise ValueError('scope missing')
        self.scope = scope
        self.last = -1
        self.used = set()
        self.candidates = set()
        self.count = 0
        self.disabled = None

    def before(self, scope, at):
        """Conditional association for a single next use, prefix only."""
        if not valid(scope) or scope != self.scope or not time_ok(at) or at <= self.last:
            return Link(None, 'unverified_prefix')
        if self.disabled:
            return Link(None, self.disabled)
        if self.count == len(self.candidates) == 1:
            return Link(next(iter(self.candidates)), 'one_possible_basis')
        return Link(None, 'multiple' if self.count else 'empty')

    def invalidate(self, reason='incomplete'):
        self.disabled = self.disabled or reason
        self.candidates.clear()
        self.count = 0
        return Link(None, self.disabled)

    def settle(self, scope, at, approvals=(), uses=(), *, complete):
        """One closed timestamp group. A returned link applies only to a sole use."""
        if self.disabled:
            return Link(None, self.disabled)
        if complete is not True:
            return self.invalidate()
        if not (valid(scope) and scope == self.scope and time_ok(at) and at > self.last
                and type(approvals) is tuple and type(uses) is tuple
                and all(map(valid,approvals+uses))):
            return self.invalidate('unverified_batch')
        ids = set(approvals+uses)
        if len(ids) != len(approvals)+len(uses) or not self.used.isdisjoint(ids):
            return self.invalidate('repeated_key')
        prior = self.before(scope,at)
        self.used.update(ids)
        self.last = at
        if approvals and uses:
            return self.invalidate('mixed_time')
        if not uses:
            self.candidates.update(approvals)
            self.count += len(approvals)
            return Link(None,'no_use')
        if len(uses) > self.count:
            return self.invalidate('uncovered_use')
        self.count -= len(uses)
        if not self.count:
            self.candidates.clear()
        return prior if len(uses)==1 else Link(None,'multiple_uses')
