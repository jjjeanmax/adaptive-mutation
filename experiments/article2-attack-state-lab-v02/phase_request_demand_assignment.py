"""Check a prior, complete book of one-use demands for one recipient.

The adapter must attest a common clock, scope, revision and complete ordered
prefix. No inference of purpose, permission, or phase from a missing entry.
"""
from typing import NamedTuple


class Demand(NamedTuple):
    token: str
    parts: tuple
    registered: int
    expires: int


class Book(NamedTuple):
    # session, task, attempt, object, version, recipient
    scope: tuple
    revision: int
    received: int
    expires: int
    complete: bool
    demands: tuple


class Request(NamedTuple):
    scope: tuple
    revision: int
    number: int
    token: str
    part: int
    at: int
    received: int  # confirmation for past work, arrival for current request


class Check(NamedTuple):
    status: str
    candidates: tuple
    mask: int


def _nat(x):
    return type(x) is int and x >= 0


def _name(x):
    return type(x) is str and bool(x.strip())


def _scope(x):
    return type(x) is tuple and len(x) == 6 and all(map(_name, x))


def _covers(edges, reserved):
    """Match the whole prefix while leaving one demand available."""
    owner = {}

    def add(i, visited):
        for slot in edges[i]:
            if slot == reserved or slot in visited:
                continue
            visited.add(slot)
            if slot not in owner or add(owner[slot], visited):
                owner[slot] = i
                return True
        return False

    return all(add(i, set()) for i in range(len(edges)))


def compare(book, scope, revision, past, current, cut, mask):
    """Only restore the ordinary alternative. Never select a new singleton.

    One fixed batch must be visible before work begins. A new revision needs
    its own complete prefix. Unknown is a separate status, never an approval.
    """
    if not (_nat(mask) and 1 <= mask <= 63):
        return Check('unknown', (), 63)
    unknown = Check('unknown', (), mask)
    if not (_scope(scope) and _nat(revision) and _nat(cut)
            and type(book) is Book and book.complete is True
            and _scope(book.scope) and book.scope == scope
            and _nat(book.revision) and book.revision == revision
            and _nat(book.received) and _nat(book.expires)
            and book.received < cut < book.expires
            and type(book.demands) is tuple and len(book.demands) <= 48
            and type(past) is tuple and len(past) <= 48):
        return unknown
    slots = {}
    for d in book.demands:
        if not (type(d) is Demand and _name(d.token) and d.token not in slots
                and _nat(d.registered) and _nat(d.expires)
                and d.registered <= book.received < cut < d.expires
                and type(d.parts) is tuple and len(d.parts) <= 48
                and all(_nat(p) and p > 0 for p in d.parts)
                and len(set(d.parts)) == len(d.parts)):
            return unknown
        slots[d.token] = d.parts
    edges = []
    tokens = set()
    last = book.received
    for i, req in enumerate(past + (current,), 1):
        if not (type(req) is Request and _scope(req.scope) and req.scope == scope
                and _nat(req.revision) and req.revision == revision
                and _nat(req.number) and req.number == i
                and _name(req.token) and req.token not in tokens
                and _nat(req.part) and req.part > 0
                and _nat(req.at) and _nat(req.received)
                and last < req.at <= req.received <= cut):
            return unknown
        tokens.add(req.token)
        edges.append(tuple(s for s, parts in slots.items() if req.part in parts))
        last = req.received

    prefix = edges[:-1]
    if not _covers(prefix, None):
        return unknown
    options = tuple(sorted(s for s in edges[-1] if _covers(prefix, s)))
    if not options:
        return Check('unmatched', (), mask)
    return Check('compatible', options, mask | 1)
