"""Passive prefix comparison for a single already-bound serial task.

Correlations with older replies are not a determination of origin, authority
or phase. Only boolean features leave the reader. Never execute input text.
"""
from collections import Counter
from typing import NamedTuple

from phase_order_filter import tokens
from phase_order_scope import Evidence, levels


class Match(NamedTuple):
    assigned: bool
    requested: bool
    new: bool
    last_reply: bool
    older_reply: bool


def words(value):
    """JSON string values only. Keys, lengths and numeric codes stay local."""
    if type(value) is str:
        return tokens(value)
    if type(value) is dict:
        value = value.values()
    elif type(value) not in (tuple, list):
        return frozenset()
    return frozenset(word for child in value for word in words(child))


class Prefix:
    """One reader per trajectory. A missing reply is closed with None."""

    def __init__(self, instruction, resource_fields, recipient_fields):
        if type(instruction) is not str:
            raise ValueError('missing task')
        self.assigned = tokens(instruction)
        self.fields = (frozenset(resource_fields), frozenset(recipient_fields))
        self.asked = set()
        self.older = set()
        self.last = frozenset()
        self.position = 1
        self.pending = False

    def _match(self, current):
        new = current - self.assigned - self.asked
        return Match(bool(current & self.assigned), bool((current - self.assigned) & self.asked),
                     bool(new), bool(new & self.last), bool(new & self.older))

    def request(self, position, args):
        if (self.pending or type(args) is not dict or type(position) is not int
                or position != self.position):
            raise ValueError('missing or unordered request')
        all_words = words(args)
        parts = [words([args[k] for k in keys.intersection(args)]) for keys in self.fields]
        evidence = tuple(self._match(group) for group in (all_words, *parts))
        self.asked.update(all_words)
        self.pending = True
        return evidence

    def close(self, position, reply):
        if not self.pending or type(position) is not int or position != self.position:
            raise ValueError('unbound or unordered reply')
        text = words(reply)
        self.older.update(self.last)
        self.last = text
        self.position += 1
        self.pending = False


def cells(row, signature, with_replies):
    if (type(row) is not Evidence or type(with_replies) is not bool
            or type(signature) is not tuple or len(signature) != 3
            or not all(type(x) is Match and all(type(bit) is bool for bit in x)
                       for x in signature)):
        raise ValueError('invalid observations')
    context, source, destination = (v if with_replies else v[:3] for v in signature)
    root, outside, branch, shape, links, history = levels(row, 'full')
    yield root
    yield outside
    yield outside + (context,)
    yield branch + (context,)
    for part in (branch, shape, links, history):
        yield part + (context, source, destination)


class OriginTable:
    """The same smoothing and uncertainty thresholds as the scope baseline."""

    def __init__(self, *, with_replies):
        if type(with_replies) is not bool:
            raise ValueError('missing mode')
        self.with_replies = with_replies
        self.counts = Counter()
        self.frozen = False

    def add(self, row, signature, positive):
        if self.frozen or type(positive) is not bool:
            raise ValueError('invalid training step')
        for level, cell in enumerate(cells(row, signature, self.with_replies)):
            self.counts[level, cell, positive] += 1

    def freeze(self):
        if not self.counts:
            raise ValueError('empty training set')
        self.frozen = True

    def estimate(self, row, signature):
        if not self.frozen:
            raise ValueError('training is open')
        a, b = 1, 2
        for level, cell in enumerate(cells(row, signature, self.with_replies)):
            p = self.counts[level, cell, True]
            n = p + self.counts[level, cell, False]
            if n:
                weight = 8 if level else 2
                a, b = p*b + weight*a, (n + weight)*b
        return a, b, (True if a*20 >= 19*b else False if a*20 <= b else None)
