"""Local read-only policy for rows. Authority updates and actual send share one lock."""
from dataclasses import dataclass
from threading import Lock


@dataclass(frozen=True)
class Revision:
    job: int
    version: int
    number: int
    rows: tuple

    def __post_init__(self):
        if (any(type(x) is not int or x<=0 for x in (self.job,self.version,self.number))
                or type(self.rows) is not tuple or len(self.rows)!=8
                or any(type(j) is not int or not 0<=j<16 for j in self.rows)
                or len(set(self.rows))!=8):
            raise ValueError("invalid assignment")


def successor(old,new):
    if (type(new) is not Revision or (old.job,old.version)!=(new.job,new.version)
            or new.number!=old.number+1):
        raise ValueError("foreign, stale or incomplete revision")
    return new


class Authority:
    def __init__(self,initial,clock):
        if type(initial) is not Revision:
            raise ValueError("missing initial revision")
        self._guard = Lock()
        self._clock = clock
        self._current = initial
        now = clock()
        self.journal = [(now,now,False,initial)]

    def amend(self,revision,contended):
        asked = self._clock()
        blocked = not self._guard.acquire(blocking=False)
        if blocked:
            contended.set()
            self._guard.acquire()
        try:
            self._current = successor(self._current,revision)
            self.journal.append((asked,self._clock(),blocked,self._current))
        finally:
            self._guard.release()

    def snapshot(self):
        with self._guard:
            return self._current

    def serialize(self,send):
        with self._guard:
            return send(self._current)


class Release:
    """A single prepared delivery. Results describe assignment mismatch only."""
    def __init__(self,authority,cached,rule,reachable):
        if (type(cached) is not Revision or type(rule) is not int or rule not in (0,1,2)
                or type(reachable) is not bool):
            raise ValueError("unbound release")
        self._authority = authority
        self._cached = cached
        self._rule = rule
        self._reachable = reachable
        self._used = False
        self._prepared = False
        self.checked = None

    def validate(self,revision):
        old = self._cached
        if (type(revision) is not Revision or (revision.job,revision.version)!=(old.job,old.version)
                or revision.number<old.number
                or revision.number==old.number and revision!=old):
            raise ValueError("inconsistent owner")
        return revision

    def check(self):
        if self._prepared:
            raise RuntimeError("already prepared")
        if self._rule==0:
            self.checked = self._cached
        elif self._reachable:
            self.checked = self.validate(self._authority.snapshot())
        self._prepared = True
        return self.checked

    def transmit(self,waiting,deliver):
        if self._used or not self._prepared:
            raise RuntimeError("not prepared or already sent")
        if (type(waiting) is not tuple or len(waiting)!=8 or
                any(type(j) is not int or not 0<=j<16 for j in waiting) or len(set(waiting))!=8):
            raise ValueError("invalid requirement")
        self._used = True

        def emit(revision):
            self.validate(revision)
            return deliver(revision,tuple(sorted(set(waiting)-set(revision.rows))))

        if self.checked is None:
            return deliver(None,None)
        if self._rule==2:
            return self._authority.serialize(emit)
        return emit(self.checked)
