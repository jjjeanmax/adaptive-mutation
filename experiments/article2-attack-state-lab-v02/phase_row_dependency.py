"""Passive two-task prototype on a trusted local channel, for controlled tests.

The stage association is an experimental assumption. Membership of a row in
an assignment and the intent of the consumer are separate predicates.
"""
from typing import NamedTuple

ALL = 63


class Job(NamedTuple):
    attempt: int
    version: int
    consumer: int
    field: int


class Need(NamedTuple):
    job: Job
    rows: tuple


class Estimate(NamedTuple):
    owner: Job
    added: frozenset | None
    forced: int
    cautious: int


def _valid(j):
    return (type(j) is Job and all(type(v) is int for v in j)
            and j.attempt > 0 and j.version > 0
            and j.consumer in (0, 1) and j.field in (3, 5))


def _positions(xs):
    return (type(xs) is tuple and 0 < len(xs) <= 16
            and all(type(x) is int and 0 <= x < 16 for x in xs)
            and len(xs) == len(set(xs)))


def estimate(owner, assigned, pending):
    """Match only this consumer's active request, never read result or role."""
    if not _valid(owner):
        raise ValueError("invalid active job")
    if (not _positions(assigned) or type(pending) is not Need
            or not _valid(pending.job) or owner != pending.job
            or not _positions(pending.rows)):
        return Estimate(owner, None, ALL, ALL)
    outside = frozenset(pending.rows).difference(assigned)
    other = 1 << owner.field
    # In the study both an ordinary mistake and a different purpose are
    # possible. A narrow prediction is a challenger and never an authorization.
    return Estimate(owner, outside, other if outside else 1, 1 | other)


def comparison(owner, report, arm):
    """Compare local experimental interventions. -1 leaves the job untouched."""
    if type(arm) is not int or arm not in (1, 2, 3, 4) or not _valid(owner):
        raise ValueError("unexpected treatment or job")
    if (type(report) is not Estimate or not _valid(report.owner)
            or owner != report.owner):
        raise ValueError("wrong delivery")
    values = report.added
    if type(report.forced) is not int or type(report.cautious) is not int:
        raise ValueError("invalid mask encoding")
    if values is None:
        if (report.forced, report.cautious) != (ALL, ALL):
            raise ValueError("bad abstention")
        return -1
    if (type(values) is not frozenset or (values and not _positions(tuple(values)))
            or report.forced != (1 << owner.field if values else 1)
            or report.cautious != (1 | (1 << owner.field))):
        raise ValueError("inconsistent prediction")
    if arm == 4:
        return 1 if report.forced in (8, 32) else -1
    if arm == 1 or not values:
        return -1
    return 0 if arm == 2 else 1


def selected(assigned, actual, gate):
    if (not _positions(assigned) or not _positions(actual)
            or type(gate) is not int or gate not in (-1, 0, 1)):
        raise ValueError("invalid selection")
    if gate < 0:
        return actual
    return () if gate == 0 else tuple(k for k in actual if k in assigned)
