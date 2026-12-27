"""Passive two-task observer with a receiver-owned record of current assignments.

One local owner serializes committed assignment changes, readout and use.
An assignment authorizes association of a *measurement* with a job. It never
authorizes actions. The existing two fixed attempts cannot be replaced here.
New attempts, operands, worker generations or sessions require a new receiver.
Only the owner can know about unreported changes. Clock is local monotonic ns.
"""
from collections import Counter
from dataclasses import dataclass
from threading import Lock
from time import perf_counter_ns
from typing import NamedTuple

from phase_request_entry_observer import EntryObserver, GAP, UNKNOWN, name, natural


class Assignment(NamedTuple):
    resource: int
    version: int
    recipient: int
    plan: int


@dataclass(frozen=True, slots=True, eq=False)
class Revision:
    # Identity is local to this owner. An equal replacement is still a new grant.
    number: int
    value: Assignment | None


class Stamp(NamedTuple):
    task: Revision
    shared: Revision
    serial: int


class Application(NamedTuple):
    checked: int
    used: int
    done: int
    accepted: bool
    pair: tuple


def valid(value):
    return (value is None or
            (type(value) is Assignment and all(natural(i) and i>0 for i in value)))


class Receiver:
    """The owner is authoritative for assignments, not for the phase label.

    The caller publishes every committed replacement under the same lock as
    consumption. No write on rollback. Links to the archived task IDs and
    attempt are sealed in FixedSession. Loss of the owner invalidates all grants.
    Immutable text, integers and plain built-in event containers are assumed.
    """
    def __init__(self, seats, model, operands, opened, assignments, shared,
                 *, clock=perf_counter_ns):
        if (type(assignments) is not tuple or len(assignments)!=2 or
                not all(valid(v) for v in (*assignments,shared))):
            raise ValueError('invalid receiver assignment')
        self._entry = EntryObserver(seats,model,operands,opened)
        self.frames = self._entry.state.frames
        self._lock = Lock()
        self._clock = clock
        self._serial = 0
        self._online = True
        self._tasks = [Revision(0,v) for v in assignments]
        self._shared = Revision(0,shared)
        self._pending = {}
        self._totals = Counter()

    def _index(self,frame):
        for i, current in enumerate(self.frames):
            if current is frame:
                return i
        raise ValueError('unknown local frame')

    def replace(self,frame,value):
        """One committed change. None removes a grant without resetting its number."""
        with self._lock:
            k = self._index(frame)
            if not valid(value):
                raise ValueError('invalid grant')
            self._tasks[k] = Revision(self._tasks[k].number+1,value)
            self._serial += 1

    def replace_shared(self,value):
        with self._lock:
            if not valid(value):
                raise ValueError('invalid common input')
            self._shared = Revision(self._shared.number+1,value)
            self._serial += 1

    def disconnect(self):
        """Re-enrolment is mandatory after losing the source."""
        with self._lock:
            self._online = False
            self._pending.clear()

    def revoke(self,token):
        with self._lock:
            self._entry.revoke(token)
            if name(token):
                self._pending.pop(token,None)

    def _stamp(self,k):
        task = self._tasks[k]
        if (self._online and task.value is not None and
                self._shared.value is not None):
            return Stamp(task,self._shared,self._serial)
        return None

    def snapshot(self):
        """For independent comparison only. No mutation through this view."""
        with self._lock:
            return self._stamp(0),self._stamp(1)

    def begin(self,events,samples,start):
        with self._lock:
            self._pending.clear()
            answers = self._entry.begin(events,samples,start)
            if self._entry.state.pending is not None and self._online:
                cut,calls,_ = self._entry.state.pending
                for call,answer in zip(calls,answers,strict=True):
                    k = answer.index
                    if k>=0:
                        stamp = self._stamp(k)
                        if stamp is not None:
                            self._pending[call.token] = (
                                k,stamp,start+min(GAP,answer.until-cut))
            return answers

    def record(self,token,frame,operand,length):
        """Apply once to the owner's numeric counter. Never return a reusable permit."""
        with self._lock:
            if not natural(length):
                raise ValueError('bad byte count')
            at = self._clock()
            item = self._pending.pop(token,None) if name(token) else None
            active = self._entry._active.get(token) if item else None
            pair = self._entry.take(token,frame,operand,at)
            ok = False
            k = -1
            if item and active and self._online:
                index,stamp,until = item
                ok = bool(self.frames[index] is frame and frame.operand is operand
                          and self._entry.state.registry.current(frame)
                          and not self._entry.state.failed and self._entry.state.pending
                          and self._tasks[index] is stamp.task and self._shared is stamp.shared
                          and 0 < at-self._entry._start and at<until)
                k = index if ok else -1
            checked = self._clock()
            used = self._clock()
            monotonic = self._entry._time(checked) and self._entry._time(used)
            if not (monotonic and ok and used<until):
                k,ok,pair = -1,False,UNKNOWN
            self._totals[k,pair] += length
            done = self._clock()
            if not self._entry._time(done) or (ok and done>=until):
                self._totals[k,pair] -= length
                if not self._totals[k,pair]:
                    del self._totals[k,pair]
                self._totals[-1,UNKNOWN] += length
                ok,pair = False,UNKNOWN
            return Application(checked,used,done,ok,pair)

    def finish(self,close,now):
        with self._lock:
            self._pending.clear()
            return self._entry.finish(close,now)

    def totals(self):
        with self._lock:
            return self._totals.copy()
