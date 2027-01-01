"""Passive two-source check for a versioned object, with no phase inference.

The scheduler and catalog are trusted to bind one job generation and to
never reuse a publication key for different bytes. If the caller cannot
guarantee either snapshot, it must pass None. This check is not evidence
of user intent or of the phase of a security incident.
"""
from dataclasses import dataclass
from enum import Enum


class Finding(Enum):
    CONSISTENT = "match"
    INCONSISTENT = "conflict"
    INDETERMINATE = "unknown"


@dataclass(frozen=True)
class Binding:
    session: int
    task: int
    epoch: int
    recipient: int
    resource: int


@dataclass(frozen=True)
class Object:
    resource: int
    public_number: int
    publication: int


@dataclass(frozen=True)
class Order:
    binding: Binding
    required: Object


def valid(record):
    return all(type(field) is int and field > 0 for field in vars(record).values())


def assess(active, order, observed, *, number_only=False):
    """Check a snapshot. Refresh under the storage lock for a use-time result."""
    if type(number_only) is not bool:
        raise TypeError("number_only must be boolean")
    if (type(active) is not Binding or type(order) is not Order
            or type(order.binding) is not Binding or type(order.required) is not Object
            or type(observed) is not Object or not valid(active) or not valid(order.binding)
            or not valid(order.required) or not valid(observed)
            or active != order.binding or active.resource != observed.resource
            or active.resource != order.required.resource):
        return Finding.INDETERMINATE
    same = order.required.public_number == observed.public_number
    if not number_only:
        same = same and order.required.publication == observed.publication
    return Finding.CONSISTENT if same else Finding.INCONSISTENT
