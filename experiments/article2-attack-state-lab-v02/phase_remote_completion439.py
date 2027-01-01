"""Passive retirement of one accepted root with serial remote continuations.

The accepting service owns one durable head per execution. Each commit consumes
the current step and installs either a unique successor or an irreversible end.
Independent roots and parallel fan-out require separate records. Inputs must
come from a trusted source that covers all continuations. A terminal head says
nothing about intent, success, or a phase of another task.
"""
from typing import NamedTuple


class Execution(NamedTuple):
    group: int
    slot: int
    generation: int


class Head(NamedTuple):
    execution: Execution
    step: int
    ended: bool


def _check(key):
    if type(key) is not Execution or any(type(i) is not int or i <= 0 for i in key):
        raise ValueError("execution identity")


class Completion:
    """One serialized consumer. A lost delta needs an authoritative snapshot."""

    def __init__(self):
        self._lanes = {}

    def begin(self, key, *, complete):
        _check(key)
        current = self._lanes.get((key.group, key.slot))
        if type(complete) is not bool or (current and key.generation <= current[0].execution.generation):
            raise ValueError("stale registration")
        self._lanes[key.group, key.slot] = (Head(key, 1, False), False, complete)

    def close(self, key):
        _check(key)
        lane = key.group, key.slot
        current = self._lanes.get(lane)
        if current and current[0].execution == key:
            self._lanes[lane] = current[0], True, current[2]
            return True
        return False

    def observe(self, event, *, snapshot=False):
        if type(event) is not Head or type(snapshot) is not bool:
            raise ValueError("head required")
        key, step, ended = event
        _check(key)
        if type(step) is not int or step <= 0 or type(ended) is not bool:
            raise ValueError("malformed head")
        lane = key.group, key.slot
        record = self._lanes.get(lane)
        if not record or record[0].execution != key:
            return False
        head, closed, complete = record
        if not complete or step < head.step or event == head:
            return False
        if head.ended:
            self._lanes[lane] = head, closed, False
            raise ValueError("continuation after terminal state")
        # A delta ending n requires that n was already known. A handoff
        # consumes n and publishes n+1 in the same service transaction.
        if not snapshot and step != head.step + int(not ended):
            return False
        self._lanes[lane] = event, closed, complete
        return True

    def retired(self, key):
        _check(key)
        current = self._lanes.get((key.group, key.slot))
        return bool(current and current[0].execution == key and current[1]
                    and current[2] and current[0].ended)
