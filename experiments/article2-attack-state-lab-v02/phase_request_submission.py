"""Identify the only still possible first submission in a scoped event prefix.

A reference must identify one immutable task version within one workflow.
Each fact must already have been delivered by the cut-off. The caller must
establish completeness of the creation evidence, the one-shot property
and validity of any terminal events. There is no inferred security label.
"""
from typing import NamedTuple

CREATE, BACKUP, SENT, RETURNED, CLOSED = range(5)


class Fact(NamedTuple):
    scope: bytes
    version: bytes
    kind: int
    occurred: int
    received: int


class Match(NamedTuple):
    versions: frozenset
    incomplete: bool

    def unique(self):
        if not self.incomplete and len(self.versions) == 1:
            return next(iter(self.versions))
        return None


def _time(t):
    return type(t) is int and t >= 0


def available(facts, scope, cutoff, *, complete=False, one_shot=False,
              return_after_send=False, terminal=False):
    """Use only the strict prefix and refuse to narrow on an unresolved gap."""
    invalid = Match(frozenset(), True)
    if type(scope) is not bytes or not scope or not _time(cutoff):
        return invalid
    created, consumed = set(), set()
    for fact in facts:
        if type(fact) is not Fact or not _time(fact.received):
            return invalid
        if fact.received >= cutoff:
            continue
        if (type(fact.scope) is not bytes or fact.scope != scope
                or type(fact.version) is not bytes or not fact.version
                or type(fact.kind) is not int or not CREATE <= fact.kind <= CLOSED
                or not _time(fact.occurred) or fact.occurred > fact.received):
            return invalid
        if fact.kind in (CREATE, BACKUP):
            created.add(fact.version)
        elif (fact.kind == SENT or (return_after_send is True and fact.kind == RETURNED)
              or (terminal is True and fact.kind == CLOSED)):
            consumed.add(fact.version)
    incomplete = (complete is not True or one_shot is not True or
                  not consumed.issubset(created))
    candidates = created - consumed if one_shot is True else created
    return Match(frozenset(candidates), incomplete or not candidates)
