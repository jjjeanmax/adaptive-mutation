"""Passive evidence about task purpose, kept separate from attack phase.

The caller supplies a trusted versioned catalog and scoped observations.
A purpose remains possible if it accounts for every observed object.
Missing objects in a partial list never exclude a purpose. No conclusion
about permission, intent, or membership in an incident follows from it.
"""
from typing import NamedTuple

from phase_request_history import key
from phase_task_completion import Task


class Read(NamedTuple):
    task: Task
    obj: str
    received: int
    position: int


class Dispatch(NamedTuple):
    task: Task
    objects: frozenset
    received: int
    position: int


class Purpose(NamedTuple):
    compatible: frozenset
    reason: str
    used_dispatch: bool = False


def _ns(value):
    return type(value) is int and value >= 0


def _objects(items):
    return type(items) is frozenset and items and all(map(key,items))


class PurposeCatalog:
    """One trusted catalog for a service and build, supplied before queries.

    Sequence numbers are only meaningful within one serialized, authenticated
    observation channel. With clocks alone, equal times are not ordered.
    Evidence beyond the cutoff is ignored, including later contradictory
    content. The target's own receipt must be the current observation.
    """
    def __init__(self, service, version, rows):
        if not (key(service) and key(version) and type(rows) is dict and rows
                and all(key(k) and _objects(v) for k,v in rows.items())):
            raise ValueError('invalid catalog')
        self.service = service
        self.version = version
        self.all = frozenset(rows)
        self.index = {}
        for purpose,objects in rows.items():
            for obj in objects:
                self.index.setdefault(obj,set()).add(purpose)

    def estimate(self, current, previous=(), dispatch=None, *, serialized=False, margin=0):
        invalid = Purpose(self.all,'unbound')
        if not (type(current) is Read and type(current.task) is Task
                and all(map(key,current.task)) and current.task.service==self.service
                and current.task.version==self.version and key(current.obj)
                and _ns(current.received) and _ns(current.position)
                and type(previous) is tuple and type(serialized) is bool and _ns(margin)):
            return invalid

        def visible(item):
            if serialized:
                return item.position<current.position and item.received<=current.received
            return item.received+2*margin<current.received

        observed = {current.obj}
        positions = set()
        for item in previous:
            if type(item) is not Read or not _ns(item.received) or not _ns(item.position):
                return invalid
            if not visible(item):
                continue
            if (type(item.task) is not Task or item.task!=current.task or not key(item.obj)
                    or serialized and item.position in positions):
                return invalid
            positions.add(item.position)
            observed.add(item.obj)
        used = False
        if dispatch is not None:
            if (type(dispatch) is not Dispatch or not _ns(dispatch.received)
                    or not _ns(dispatch.position)):
                return invalid
            if visible(dispatch):
                if (type(dispatch.task) is not Task or dispatch.task!=current.task or not _objects(dispatch.objects)
                        or serialized and dispatch.position in positions):
                    return invalid
                if not observed <= dispatch.objects:
                    return Purpose(self.all,'inconsistent')
                observed.update(dispatch.objects)
                used = True
        candidates = set(self.all)
        for obj in observed:
            candidates.intersection_update(self.index.get(obj,()))
        if not candidates:
            return Purpose(self.all,'outside_catalog',used)
        return Purpose(frozenset(candidates),'compatible',used)
