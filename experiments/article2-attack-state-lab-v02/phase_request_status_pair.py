"""Passive per-response agreement, evaluated only on closed observations.

An authenticated caller owns one scope and the clock. It calls status()
once per closed request when the next observation group begins. No waiting
or later repairs. The two logs may share the same underlying error.
"""
from typing import NamedTuple
from phase_request_history import key


class Completed(NamedTuple):
    scope: tuple
    request: str
    before: str
    after: str
    code: int
    arrived: int


def _valid(row):
    return (type(row) is Completed and type(row.scope) is tuple
            and len(row.scope)==3 and key(row.scope[0]) and key(row.scope[1])
            and type(row.scope[2]) is int and row.scope[2]>0
            and key(row.request) and key(row.before) and key(row.after)
            and type(row.code) is int and 100<=row.code<=599
            and type(row.arrived) is int and row.arrived>=0)


def status(service,recipient,cutoff,*,verified=False):
    """Match one exact event or return no code. A tie cannot provide evidence."""
    if (verified is not True or not _valid(service) or not _valid(recipient)
            or type(cutoff) is not int or max(service.arrived,recipient.arrived)>=cutoff
            or service[:-1]!=recipient[:-1]):
        return None
    return service.code
