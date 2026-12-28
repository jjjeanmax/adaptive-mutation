"""Passive context of a versioned operation. Output does not label intent or phases."""
from dataclasses import dataclass
from enum import Enum


class Finding(str, Enum):
    MATCH = 'match'
    DIFFERENT = 'different'
    MISSING = 'missing'
    TIED = 'tied'
    MULTIPLE = 'multiple'
    UNBOUND = 'unbound'


@dataclass(frozen=True)
class Notice:
    received: int
    source: int
    key: int
    start: bool
    revision: str | None


@dataclass(frozen=True)
class Update:
    received: int
    source: int
    revision: str | None
    parents: tuple[str,...]


@dataclass(frozen=True)
class Result:
    finding: Finding
    key: int | None = None
    registered_before: bool | None = None
    revised: bool = False


def stamp(value):
    if type(value) is not int or value<0:
        raise ValueError('bad timestamp')


class ReleaseContext:
    """The adapter identifies a separate attempt by its unique job key.
    Both observed updates and manifest publication must precede the request.
    A detected gap on a task or an ambiguous update never proves a mismatch.
    One instance covers one process and repository, in arrival order.
    """
    def __init__(self):
        self.open = {}
        self.seen = set()
        self.latest = {}
        self.now = -1
        self.last_event = -1
        self.registrations = {}
        self.manifests = {}

    def _time(self,at,source):
        stamp(at)
        stamp(source)
        if at<self.now or source>at:
            raise ValueError('bad delivery order')
        self.now = self.last_event = at

    def document(self,revision,name,version,received):
        if not all(type(k) is str and k for k in (revision,name,version)):
            raise ValueError('missing manifest fields')
        self._time(received,received)
        k = (revision,name)
        if k not in self.manifests:
            self.manifests[k] = version
        elif self.manifests[k]!=version:
            self.manifests[k] = None

    def register(self,name,version,source,received):
        if not all(type(k) is str and k for k in (name,version)):
            raise ValueError('bad registry entry')
        self._time(received,source)
        k = (name,version)
        if k not in self.registrations:
            self.registrations[k] = source
        elif self.registrations[k]!=source:
            self.registrations[k] = None

    def observe(self,event):
        if isinstance(event,Notice):
            if (type(event.key) is not int or event.key<0 or type(event.start) is not bool
                    or (event.start and (not event.revision or type(event.revision) is not str))
                    or (not event.start and event.revision is not None)):
                raise ValueError('invalid task notice')
            self._time(event.received,event.source)
            if event.start:
                if event.key in self.seen:
                    raise ValueError('reused job')
                self.open[event.key] = event
                self.seen.add(event.key)
            else:
                start = self.open.get(event.key)
                if start is None or start.source>=event.source:
                    raise ValueError('bad completion')
                self.open.pop(event.key)
                self.latest.pop(event.key,None)
        elif isinstance(event,Update):
            if (type(event.parents) is not tuple or
                    not all(type(p) is str and p for p in event.parents) or
                    (event.revision is not None and
                     (not event.revision or type(event.revision) is not str))):
                raise ValueError('invalid update')
            self._time(event.received,event.source)
            for key,task in self.open.items():
                if event.source<task.source:
                    continue
                prev = self.latest.get(key)
                if (event.source==task.source or event.revision is None or
                        event.parents!=(task.revision,) or event.revision==task.revision or
                        (prev is not None and prev.source>=event.source) or
                        (key in self.latest and prev is None)):
                    self.latest[key] = None
                else:
                    self.latest[key] = event
        else:
            raise ValueError('unknown source')

    def issue(self,at,name,proposed,*,refresh=False):
        stamp(at)
        if (at<self.now or type(refresh) is not bool
                or not all(type(k) is str and k for k in (name,proposed))):
            raise ValueError('invalid operation')
        self.now = at
        if at==self.last_event:
            return Result(Finding.TIED)
        if len(self.open)!=1:
            return Result(Finding.MULTIPLE if self.open else Finding.MISSING)
        key,task = next(iter(self.open.items()))
        use = refresh and key in self.latest
        if use and self.latest[key] is None:
            return Result(Finding.UNBOUND,key)
        rev = self.latest[key].revision if use else task.revision
        actual = self.manifests.get((rev,name))
        if not actual:
            return Result(Finding.MISSING,key)
        seen = self.registrations.get((name,actual))
        early = True if seen is not None and seen<task.source else None
        return Result(Finding.MATCH if proposed==actual else Finding.DIFFERENT,key,early,use)
