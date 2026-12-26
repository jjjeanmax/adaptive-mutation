"""Passive two-outcome projection for a trusted local object holder.

Only the caller keeps the phase alternatives. The holder sees one question.
An authenticated, timely reply is an assumption, not an outcome of this code.
A result is final at the supplied cutoff. No authority to act is conferred.
"""
from typing import NamedTuple

from phase_request_frontier import Frontier
from phase_request_history import ALL, key
from phase_request_reconciled_hint import Hint, identity, union


class Question(NamedTuple):
    scope: tuple  # session, task, version
    tick: int
    hint: Hint
    members: frozenset


class Answer(NamedTuple):
    question: Question
    included: bool
    received: int


class Choice(NamedTuple):
    fallback: int = ALL
    count: int = 0
    question: Question | None = None
    yes: int = ALL
    no: int = ALL


def number(x):
    return type(x) is int and x >= 0


def valid(scope, tick, hint):
    if (type(scope) is not tuple or len(scope) != 3 or not all(map(key, scope[:2]))
            or not number(scope[2]) or not scope[2] or not number(tick)
            or type(hint) is not Hint):
        return False
    try:
        identity(hint)
    except ValueError:
        return False
    return True


def select(table, guard, scope, tick, hint):
    """Call after a valid intake and before closure, without the current object.

    Table and explicit guard refer to the same committed history. The None
    entry includes every object absent from the table. The choice is invariant
    to renaming and insertion order of seen objects.
    """
    if (not valid(scope, tick, hint) or type(table) is not Frontier or tick <= table.after
            or not guard.valid):
        return Choice()
    _, row = table.hosts.get(hint.service, table.hosts[None])
    if None not in row:
        return Choice()
    values = {}
    fallback = 0
    for obj, pair in row.items():
        rule = pair[hint.method == 'POST']
        aged = any(lo <= tick <= hi for lo, hi in rule.spans)
        value = rule.aged if aged else rule.fresh
        gated = union((value,), guard, hint.before)[2]
        fallback |= gated
        values[obj] = gated
    outcomes = set(values.values())
    if len(outcomes) != 2:
        return Choice(fallback, len(outcomes))
    other = values[None]
    yes, = outcomes - {other}
    members = frozenset(k for k, v in values.items() if v == yes)
    query = Question(scope, tick, hint._replace(repeated=None), members)
    return Choice(fallback, 2, query, yes, other)


def resolve(choice, reply, cutoff, *, uncertainty=0):
    """One call per choice at a frozen cutoff. Unknown or invalid replies add nothing."""
    q = choice.question
    if (q is None or type(reply) is not Answer or type(reply.question) is not Question
            or type(reply.included) is not bool or not number(reply.received)
            or not number(cutoff) or not number(uncertainty)):
        return choice.fallback
    got = reply.question
    if (not valid(got.scope, got.tick, got.hint) or type(got.members) is not frozenset
            or len(got.members) != len(q.members) or not all(map(number, got.members))
            or got != q or q.tick + 2*uncertainty >= reply.received
            or reply.received + 2*uncertainty >= cutoff):
        return choice.fallback
    return choice.yes if reply.included else choice.no
