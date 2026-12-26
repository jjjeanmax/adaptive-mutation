"""Passive request inference with independent, scoped composition evidence.

Inputs are authenticated upstream. The three roles must come from separate
trusted origins and each provide a complete current snapshot per request
(including invalidations). No label or future outcome belongs in a snapshot.
"""
from typing import NamedTuple
import re

from phase_request_history import ALL
from phase_request_tasks import Call, valid


class Decision(NamedTuple):
    mask: int
    reason: str


class Origins(NamedTuple):
    mandate: str
    owner: str
    executor: str


class Binding(NamedTuple):
    call: Call
    actor: str
    recipient: str
    environment: str


class Variant(NamedTuple):
    edition: str
    parts: frozenset  # (kind, actual component name, local alias)


class Snapshot(NamedTuple):
    origin: str
    binding: Binding
    issued: int
    received: int
    expires: int
    status: str
    variants: frozenset


def token(x):
    return type(x) is str and re.fullmatch(r'[a-zA-Z0-9_+.-]{1,128}', x) is not None


def number(x):
    return type(x) is int and x >= 0


def variant_ok(v):
    return (type(v) is Variant and token(v.edition)
            and type(v.parts) is frozenset and all(
                type(p) is tuple and len(p) == 3 and all(map(token, p))
                for p in v.parts))


def binding_ok(b):
    return type(b) is Binding and valid(b.call) and all(map(token, b[1:]))


def estimate(mask, binding, origins, snapshots, *, at, uncertainty):
    """Preserve the behavioural estimate only on joint support.

    Snapshots apply to exactly one execution attempt. No last-value carry,
    no mixing a permitted edition with parts from a different alternative.
    Times use one scale. Uncertainty bounds the error of each timestamp.
    """
    if not (type(mask) is int and 1 <= mask <= ALL and number(at)
            and number(uncertainty) and type(origins) is Origins
            and all(map(token, origins)) and len(set(origins)) == 3):
        raise ValueError('invalid model inputs')
    if not binding_ok(binding):
        return Decision(ALL, 'unbound')
    margin = 2 * uncertainty
    active = {}
    issues = set()
    for s in snapshots:
        if type(s) is not Snapshot or not number(s.received):
            issues.add('invalid')
            continue
        if s.received > at:
            continue
        if not token(s.origin) or s.origin not in origins:
            issues.add('origin')
            continue
        if not binding_ok(s.binding) or s.binding != binding:
            issues.add('binding')
            continue
        if not (number(s.issued) and number(s.expires)
                and s.issued <= s.received < s.expires):
            issues.add('invalid')
            continue
        if not (s.received + margin < at and at + margin < s.expires):
            # A simultaneous replacement can invalidate the preceding fact.
            issues.add('boundary')
            continue
        if s.status != 'current':
            issues.add(s.status if s.status in ('gap', 'revoked') else 'invalid')
            continue
        if (type(s.variants) is not frozenset or not s.variants or
                not all(map(variant_ok, s.variants)) or
                (s.origin == origins.executor and len(s.variants) != 1)):
            issues.add('invalid')
            continue
        if s.origin in active:
            issues.add('duplicate')
        active[s.origin] = s.variants
    if issues:
        return Decision(ALL, min(issues))
    if len(active) != 3:
        return Decision(ALL, 'missing')
    reason = compare(active[origins.mandate] & active[origins.owner],
                     next(iter(active[origins.executor])))
    return Decision(mask if reason == 'supported' else ALL, reason)


def compare(common, actual):
    """Exact support for a complete variant. No inference about authorization."""
    if actual in common:
        return 'supported'
    if not common:
        return 'disjoint'
    if not any(x.edition == actual.edition for x in common):
        return 'edition'
    return 'composition'
