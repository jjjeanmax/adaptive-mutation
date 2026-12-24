"""Passive admission of a receiving call as evidence for one parent.

This filter handles attribution, not phase classification. A trace relationship
is not evidence that the parent used the result. Live callers must separately
prove that the current task is the owner and that a receipt arrived by the cut.
"""
from collections import defaultdict
from typing import NamedTuple

from phase_invocation import Invocation, valid, time_ok, ALL


class Link(NamedTuple):
    trace: str
    child: str
    parent: str
    kind: str
    caller: tuple
    receiver: tuple


class Choice(NamedTuple):
    parent: str | None
    reason: str


def valid_link(link):
    return (type(link) is Link and all(valid(s) for s in link[:4])
            and link.child != link.parent and link.kind in ('CHILD_OF', 'FOLLOWS_FROM')
            and all(type(pair) is tuple and len(pair) == 2 and all(map(valid, pair))
                    for pair in (link.caller, link.receiver)))


def signature(link, both):
    return link.caller + link.receiver if both else link.receiver


def train(pairs, both):
    """Use only the calibration fold. One contrary link vetoes a signature."""
    support = defaultdict(set)
    rejected = set()
    for link, corrected in pairs:
        if not valid_link(link) or link.kind != 'CHILD_OF':
            continue
        key = signature(link, both)
        support[key].add(link.trace)
        if not valid_link(corrected) or link != corrected:
            rejected.add(key)
    return frozenset(k for k, ids in support.items() if len(ids) >= 3 and k not in rejected)


def attribute(link, permitted=None, both=False):
    """Accept an original, de-duplicated, unique link or give a reason."""
    if not valid_link(link):
        return Choice(None, 'unbound')
    if link.kind != 'CHILD_OF':
        return Choice(None, 'async')
    if permitted is not None and signature(link, both) not in permitted:
        return Choice(None, 'uncorroborated')
    return Choice(link.parent, 'candidate')


def contradictions(pairs, both):
    """Offline diagnostic only. Unseen links lack any independent confirmation."""
    seen, disputed = set(), set()
    for link, corrected in pairs:
        if valid_link(link) and link.kind == 'CHILD_OF':
            key = signature(link, both)
            seen.add(key)
            if not valid_link(corrected) or link != corrected:
                disputed.add(key)
    return frozenset(seen), frozenset(disputed)


def screen(link, registry, both):
    direct = attribute(link)
    if direct.parent is None:
        return direct
    key = signature(link, both)
    if key in registry[1]:
        return Choice(None, 'disputed')
    return Choice(link.parent, 'seen' if key in registry[0] else 'unseen')


class Transfer(NamedTuple):
    owner: Invocation
    trace: str
    parent: str
    child: str
    observed_ns: int
    received_ns: int


def _invocation(k):
    return (type(k) is Invocation and valid(k.session) and valid(k.task)
            and time_ok(k.serial) and valid(k.call))


def usable(owner, link, receipt, permitted, start_ns, cut_ns, expires_ns):
    """Require a separately verified handoff and a currently active owner.

    All times share a trusted monotonic clock. The caller must enforce unique
    references on a complete view, including the two endpoints. The separate
    handoff is never inferred from timing or the parent/child relation alone.
    """
    if not (_invocation(owner) and type(receipt) is Transfer
            and _invocation(receipt.owner) and receipt.owner == owner
            and type(permitted) is frozenset and valid_link(link)
            and link.trace == receipt.trace == owner.session
            and link.parent == receipt.parent == owner.call
            and link.child == receipt.child):
        return Choice(None, 'unverified_transfer')
    times = (start_ns, receipt.observed_ns, receipt.received_ns, cut_ns, expires_ns)
    if not (all(map(time_ok, times)) and start_ns <= receipt.observed_ns
            <= receipt.received_ns < cut_ns < expires_ns):
        return Choice(None, 'unavailable')
    return attribute(link, permitted, True)


def phase_candidates(prior, received, *, owner, link, receipt, permitted,
                     start_ns, cut_ns, expires_ns):
    """An unverified handoff adds no information. Contradictions stay open."""
    def valid_set(xs):
        return (type(xs) is tuple and bool(xs) and all(type(i) is int and i in ALL for i in xs)
                and tuple(sorted(set(xs))) == xs)
    if not valid_set(prior):
        return ALL
    choice = usable(owner, link, receipt, permitted, start_ns, cut_ns, expires_ns)
    if choice.parent is None or not valid_set(received):
        return prior
    return tuple(i for i in prior if i in received) or ALL
