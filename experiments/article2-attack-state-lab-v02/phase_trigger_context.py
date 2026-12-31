"""Passive context at task creation. No phase, trust, or policy decision.

One recorder per workflow, fixed origin and time horizon. Input is an ordered
sequence of original registrations, each second delivered as a complete batch.
A missing past field makes novelty unknown unless a previous match is known.
"""
from typing import NamedTuple


class Trigger(NamedTuple):
    actor: int | None
    kind: str | None
    source: int | None
    branch: str | None

    def keys(self):
        for fields in ((self.actor,), (self.actor, self.kind),
                       (self.actor, self.source, self.branch)):
            yield fields if all(fields) else None


class Signals(NamedTuple):
    actor_new: bool | None
    kind_new: bool | None
    branch_new: bool | None
    same_source: bool | None
    kind: str | None


class TriggerHistory:
    def __init__(self, target):
        if type(target) is not int or target < 1:
            raise ValueError('target repository')
        self.target = target
        self.seen = [set() for _ in range(3)]
        self.last = None

    def register(self, second, events):
        """Use strictly earlier events. Do not feed retries of the same run."""
        if type(second) is not int or second < 0 or (
                self.last is not None and second <= self.last):
            raise ValueError('one batch per second in time order')
        batch = tuple(events)
        if not batch:
            raise ValueError('empty batch')
        output = []
        for event in batch:
            if not isinstance(event, Trigger):
                raise TypeError('expected Trigger')
            for ident in (event.actor, event.source):
                if ident is not None and (type(ident) is not int or ident < 1):
                    raise ValueError('invalid identifier')
            for label in (event.branch, event.kind):
                if label is not None and (type(label) is not str or not label.strip()):
                    raise ValueError('invalid label')
            flags = [None if key is None else False if key in prior
                     else None if None in prior else True
                     for key, prior in zip(event.keys(), self.seen)]
            same = None if event.source is None else event.source == self.target
            output.append(Signals(*flags, same, event.kind))
        for event in batch:
            for key, prior in zip(event.keys(), self.seen):
                prior.add(key)
        self.last = second
        return output
