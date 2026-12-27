"""Passive diagnostic for two simultaneous grouping fields at a receiver.

The serialized receiver supplies an authoritative current Call (version changes
on every reassignment), immutable inputs and local monotonic timestamps. The
registry is trusted configuration, independent of the two observed partitions.
Only a closed, explicitly named laboratory profile maps partitions to phases.
There is no production phase inference or authority to act in this module.
"""
from typing import NamedTuple

from phase_request_history import ALL, LIMIT, key
from phase_request_tasks import Call, valid


class Catalog(NamedTuple):
    resource: int
    service: int
    edition: str
    groups: tuple  # (business grouping name, tuple of row labels)


class Field(NamedTuple):
    call: Call
    edition: str
    labels: tuple
    received: int


class Decision(NamedTuple):
    phases: int = ALL
    matches: tuple = ()
    reason: str = "incomplete"


def partition(values):
    """Equality classes, independent of the names and order of output groups."""
    seen = {}
    return tuple(seen.setdefault(x, len(seen)) for x in values)


def _ok(values, n):
    return (type(values) is tuple and len(values) == n
            and all(type(i) is int for i in values))


def _registry(catalog, call):
    if (type(catalog) is not Catalog or not key(catalog.edition)
            or type(catalog.resource) is not int or type(catalog.service) is not int
            or catalog.resource != call.query.resource or catalog.service != call.service
            or type(catalog.groups) is not tuple or not catalog.groups):
        return None
    size = None
    entries = []
    for item in catalog.groups:
        if type(item) is not tuple or len(item) != 2 or not key(item[0]):
            return None
        name, labels = item
        if type(labels) is not tuple or not labels:
            return None
        if size is None:
            size = len(labels)
        if not _ok(labels, size):
            return None
        entries.append((name, partition(labels)))
    return size, entries


def estimate(call, catalog, fields, *, start, at, classroom=False):
    """Use only the complete current pair. No previous answer is carried over."""
    if (not valid(call) or call.query.method != 'GET'
            or type(start) is not int or type(at) is not int
            or not 0 <= start < at <= start + LIMIT):
        return Decision(reason="scope_or_time")
    registry = _registry(catalog, call)
    if not registry or type(fields) is not tuple or len(fields) != 2:
        return Decision()
    n, entries = registry
    for field in fields:
        if (type(field) is not Field or not valid(field.call) or field.call != call
                or not key(field.edition) or field.edition != catalog.edition
                or type(field.received) is not int or not start <= field.received < at
                or not _ok(field.labels, n)):
            return Decision(reason="binding_or_time")
    combined = partition(zip(fields[0].labels, fields[1].labels))
    names = tuple(sorted({name for name, signature in entries if signature == combined}))
    if not names:
        return Decision(reason="unregistered")
    if classroom is not True:
        return Decision(ALL, names, "purpose_unverified")
    phases = 0
    for name in names:
        phases |= {"report": 1, "index": 9, "values": 33}.get(name, ALL)
    return Decision(phases, names, "classroom")
