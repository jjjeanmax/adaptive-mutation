"""One bounded epoch of passive continuity evidence.

The supervisor holds each worker handle for the epoch, one worker per
attempt, no delegation, reuse or shared connection. Peer observations
are supplied by the receiver, never deserialized from client data.
The collector attests the previous successful opening independently.
No work identity, proof of purpose or authority follows from an alias.
"""
from typing import NamedTuple

from phase_request_arrival import Call
from phase_request_ingress import reconcile
from phase_request_handler_history import COUNT, OPEN, UNKNOWN


class Worker(NamedTuple):
    work: str
    attempt: int
    pid: int
    assigned: int


class Peer(NamedTuple):
    pid: int
    token: str
    before: str
    service: int
    observed: int
    received: int


def _num(x):
    return type(x) is int and 0 <= x < (1 << 63)


def _word(x):
    return type(x) is str and 0 < len(x) <= 128 and not x.isspace()


class WorkLinks:
    """Strictly ordered per alias, fail closed on any gap or mismatch.

    Keep the issued token index for replay in the same epoch only.
    Advance after the current estimate, irrespective of its result.
    An invalid record never authenticates the next worker.
    """
    def __init__(self, workers):
        if (type(workers) is not tuple or not workers or
                any(type(w) is not Worker or not _word(w.work)
                    or not _num(w.attempt) or not w.attempt
                    or not _num(w.pid) or not w.pid or not _num(w.assigned)
                    for w in workers)
                or len({w.pid for w in workers}) != len(workers)
                or len({(w.work,w.attempt) for w in workers}) != len(workers)):
            raise ValueError("unique dedicated workers required")
        self._workers = {w.pid:w for w in workers}
        self._seen = set()
        self._used = set()
        self._owner = {}
        self._admitted = set()
        self._retired = set()
        self._lines = {}
        self._pending = None
        self._clock = -1
        self._broken = False
        self._issued = {}

    def get(self, token):
        return self._issued.get(token)

    def admitted(self, token):
        """Apply this guard to every new answer, including after an ACK."""
        return not self._broken and token in self._admitted

    def _stop(self):
        self._broken = True
        self._lines.clear()
        self._pending = None
        return False

    def revoke(self, pid):
        if self._broken or not _num(pid) or pid not in self._workers or self._pending is not None:
            return self._stop()
        del self._workers[pid]
        self._lines = {k:v for k,v in self._lines.items() if v[0] != pid}
        return True

    def observe(self, at, q, peers):
        if (self._broken or self._pending is not None or not _num(at)
                or at < self._clock or type(q) is not Call
                or not _word(q.before) or not _word(q.token)
                or not _num(q.service) or not _num(q.kind) or q.kind >= COUNT
                or type(q.method) is not str or q.method not in ('GET','POST')
                or q.token in self._seen):
            return self._stop()
        self._clock = at
        self._seen.add(q.token)
        self._used.add(q.before)
        p = peers[0] if type(peers) is tuple and len(peers)==1 else None
        valid = (type(p) is Peer and _num(p.pid) and p.pid in self._workers
                 and _word(p.token) and p.token == q.token
                 and _word(p.before) and p.before == q.before
                 and _num(p.service) and p.service == q.service
                 and _num(p.observed) and _num(p.received)
                 and self._workers[p.pid].assigned < p.observed <= p.received < at)
        prior_owner = self._owner.get(q.before)
        if q.before in self._retired:
            return self._stop()
        if prior_owner is not None:
            valid = valid and p.pid == prior_owner[0] and p.observed > prior_owner[1]
        pid = p.pid if valid else None
        self._owner[q.before] = (pid,at)
        if valid:
            self._admitted.add(q.token)
        self._pending = (at, q, pid)
        line = self._lines.get(q.before)
        if not line:
            return False
        pid,service,origin,start,prior = line
        if not valid or (p.pid,q.service) != (pid,service) or p.observed <= prior:
            del self._lines[q.before]
            return False
        self._issued[q.token] = (q.before,origin,start,at)
        self._lines[q.before] = (pid,service,origin,start,at)
        return True

    def finish(self, grants=None):
        """Pass () for a missing opening. None means a non-opening operation."""
        if self._broken or self._pending is None:
            return self._stop()
        at,q,pid = self._pending
        self._pending = None
        if grants is None:
            if q.method == "POST" and q.kind in (OPEN,UNKNOWN):
                return self._stop()
            return True
        checked = reconcile(q,grants)
        if checked is None:
            return self._stop()
        if checked[1]:
            self._lines.pop(q.before,None)
            after = checked[0].after
            if after in self._used:
                return self._stop()
            self._used.add(after)
            self._retired.add(q.before)
            self._owner[after] = (pid,at)
            if pid is not None:
                self._lines[after] = (pid,q.service,q.token,at,at)
        return True
