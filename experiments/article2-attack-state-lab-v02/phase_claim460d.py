"""Passive state at dequeue from a local, single-owner dispatcher."""
from dataclasses import dataclass
from phase_reference460 import UNKNOWN, UNLINKED, ALL


class Registry:
    """Immutable issue and transfer set. Visit revisions are per reference."""
    def __init__(self, source):
        from copy import deepcopy
        self._source = deepcopy(source)
        self._key = object()
        self._version = {}

    def visit(self, ref, wide):
        self._source.visit(ref,wide)
        self._version[ref] = self._version.get(ref,0)+1

    def lookup(self, ref, job):
        relation, _, wide = self._source.snapshot(ref,job)
        if relation == UNKNOWN:
            return ALL
        return (8 if wide else 2) if relation == UNLINKED else 1

    def prepare(self, job, refs):
        from types import MappingProxyType
        return MappingProxyType({(self._key,job,r):(self._version.get(r,0),self.lookup(r,job)) for r in refs})

    def choose(self, work, table):
        entry = table.get((self._key,work.job,work.ref))
        if entry is None or entry[0]!=self._version.get(work.ref,0):
            return ALL
        return entry[1]


@dataclass(frozen=True, slots=True)
class Work:
    job: int
    ref: int


class Dispatch:
    """A mutation of a pending item is distinct from a new assignment."""
    def __init__(self, job, refs):
        if type(job) is not int or job<0 or type(refs) is not tuple or not refs:
            raise ValueError('invalid owner or references')
        if any(type(r) is not int or r<0 for r in refs) or len(set(refs))!=len(refs):
            raise ValueError('invalid reference')
        self._job = job
        self._refs = frozenset(refs)
        self._pending = None
        self._claimed = False

    def offer(self, ref):
        if self._claimed:
            return False
        if type(ref) is not int or ref not in self._refs:
            raise ValueError('unexpected reference')
        self._pending = Work(self._job,ref)
        return True

    def take(self):
        if self._claimed or self._pending is None:
            raise ValueError('no pending item')
        self._claimed = True
        return self._pending
