"""Passive two-source comparison at request, before any result of that request."""
from dataclasses import dataclass
from enum import Enum


class Context(str, Enum):
    DECLARED = 'declared'
    CONFLICT = 'conflict'
    UNKNOWN = 'unknown'


@dataclass(frozen=True)
class Assessment:
    context: Context = Context.UNKNOWN
    age: int | None = None
    changed: bool | None = None


def number(x):
    return type(x) is int and x>=0


def key(x):
    return type(x) is str and bool(x)


class Branch:
    """One trusted branch at a time. Documents are indexed by (revision, object).
    Once a broken link is observed a fresh snapshot is required.
    """
    def __init__(self):
        self.now = -1
        self.last = -1
        self.current = None
        self.before = None
        self.documents = {}
        self.registered = {}
        self.incomplete = False
        self.changed_at = -1

    def _time(self,at):
        if not number(at) or at<self.now:
            raise ValueError('invalid observer time')
        self.now = at

    def update(self,at,source,before,after):
        if not number(at) or not number(source) or source>at or not key(before) or not key(after):
            raise ValueError('invalid branch notice')
        self._time(at)
        if (self.current is not None and before!=self.current or
                source<=self.last or after==before):
            self.incomplete = True
        self.current = after
        self.before = before
        self.last = source
        self.changed_at = at
        self.documents.clear()

    def file(self,at,revision,package,version):
        if not all(key(s) for s in (revision,package,version)):
            raise ValueError('bad document')
        self._time(at)
        if revision!=self.current:
            return
        prev = self.documents.get(package)
        if prev is None:
            self.documents[package] = (version,at)
        elif prev[0]!=version:
            self.documents[package] = (None,at)

    def publication(self,at,source,package,version):
        if not number(at) or not number(source) or source>at or not key(package) or not key(version):
            raise ValueError('invalid registration')
        self._time(at)
        k = package,version
        prior = self.registered.get(k)
        if prior is None:
            self.registered[k] = (source,at)
        elif prior[0]!=source:
            self.registered[k] = (None,at)

    def decide(self,at,package,proposed,*,job_revision=None,job_start=None):
        self._time(at)
        if not key(package) or not key(proposed):
            raise ValueError('invalid operation')
        if (job_revision is not None or job_start is not None) and (
                not key(job_revision) or not number(job_start) or job_start>=at):
            raise ValueError('invalid assignment')
        if self.incomplete or self.changed_at>=at or self.current is None:
            return Assessment()
        revised = None
        if job_revision is not None:
            if self.current==job_revision and self.last<job_start:
                revised = False
            elif self.before==job_revision and self.last>job_start:
                revised = True
            else:
                return Assessment()
        document = self.documents.get(package)
        if not document or not document[0] or document[1]>=at:
            return Assessment()
        expected = document[0]
        prior = self.registered.get((package,expected))
        age = at-self.last
        if prior is not None and (prior[0] is None or prior[1]>=at):
            return Assessment()
        if expected==proposed and prior is None:
            return Assessment(Context.DECLARED,age,revised)
        if expected!=proposed and prior is not None and prior[0]<at:
            return Assessment(Context.CONFLICT,age,revised)
        return Assessment(Context.UNKNOWN,age,revised)
