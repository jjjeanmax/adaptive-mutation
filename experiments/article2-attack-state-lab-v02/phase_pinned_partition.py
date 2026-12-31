"""Predict possible changes to two consumer tables using a pinned catalogue.

The task key and pin must come from the same authoritative queue entry.
External guarantees: the immutable snapshot includes every possible response,
and its coverage and revision mapping are valid until execution.
"""
from typing import NamedTuple

from phase_consumer_missing import ALL, View, infer, positive, valid_key


class Catalogue(NamedTuple):
    view: View
    # Distinct revisions can have the same possible responses.
    parts: tuple[tuple[int, tuple[int, ...]], ...] | None


class Index(NamedTuple):
    key: tuple[int, int, int]
    fallback: int
    values: tuple[tuple[int, int], ...]


def complete(parts, candidates):
    if type(parts) is not tuple or not parts or len(set(candidates)) != len(candidates):
        return False
    revisions, groups, covered = set(), set(), set()
    for part in parts:
        if type(part) is not tuple or len(part) != 2:
            return False
        rev, codes = part
        if (not positive(rev) or rev in revisions or type(codes) is not tuple
                or len(codes) < 2 or not all(positive(c) for c in codes)
                or len(codes) != len(set(codes))):
            return False
        revisions.add(rev)
        block = frozenset(codes)
        if block not in groups:
            if covered.intersection(block):
                return False
            covered.update(block)
            groups.add(block)
    return covered == set(candidates)


def prepare(catalogue):
    if type(catalogue) is not Catalogue:
        return None
    v, parts = catalogue
    base = infer(v)
    if base.key is None:
        return None
    values = ()
    if complete(parts, v.candidates):
        values = tuple((rev, infer(v._replace(candidates=codes)).outcomes)
                       for rev, codes in parts)
    return Index(v.key, base.outcomes, values)


def accept(index, entry):
    """Use only the index prepared locally. Do not deserialize an external index."""
    if (type(index) is not Index or type(entry) is not tuple or len(entry) != 4
            or not valid_key(entry[:3]) or entry[:3] != index.key):
        return ALL
    pin = entry[3]
    if positive(pin):
        for rev, mask in index.values:
            if pin == rev:
                return mask
    return index.fallback


def immediate(catalogue, entry):
    """Same selection without constructing a table before acceptance."""
    if (type(catalogue) is not Catalogue or type(entry) is not tuple or len(entry) != 4
            or not valid_key(entry[:3])):
        return ALL
    v, parts = catalogue
    base = infer(v)
    if base.key != entry[:3]:
        return ALL
    pin = entry[3]
    if positive(pin) and complete(parts, v.candidates):
        for rev, codes in parts:
            if pin == rev:
                return infer(v._replace(candidates=codes)).outcomes
    return base.outcomes
