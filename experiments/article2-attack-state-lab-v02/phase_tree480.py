"""Termination of a finite tree of delegated calls, not a phase label.

Single writer per invocation. Rooted, acyclic call identities even when a
child is dispatched back to an earlier worker pool. Identities must be
registered before dispatch. Parents retain their state through message loss.
"""
from dataclasses import dataclass
from threading import Lock
from time import perf_counter_ns


class Branch:
    """Local outgoing obligations only. Never inspect a remote registry."""
    def __init__(self,rule='tree'):
        if rule not in ('tree','counter','direct'):
            raise ValueError('unknown observer')
        self.rule=rule
        self.pending=set()
        self.issued=set()
        self.seen=set()
        self.balance=0
        self.finished=False
        self.reported=False

    def delegate(self,edge):
        if self.finished or edge is None or edge in self.issued:
            raise ValueError('closed issuer or reused child')
        self.issued.add(edge)
        self.pending.add(edge)
        self.balance+=1

    def finish(self):
        if self.finished:
            raise ValueError('already finished')
        self.finished=True
        return self._ready()

    def confirm(self,edge):
        if self.reported or edge not in self.pending:
            return False
        if self.rule=='tree':
            self.pending.remove(edge)
        elif self.rule=='direct':
            self.seen.add(edge)
        else:
            # Deliberately weak control, with no replay suppression.
            self.balance-=1
        return self._ready()

    def _ready(self):
        if self.rule=='tree':
            complete=not self.pending
        elif self.rule=='direct':
            complete=self.seen==self.pending
        else:
            complete=self.balance==0
        if self.finished and complete and not self.reported:
            self.reported=True
            return True
        return False


@dataclass(frozen=True,eq=False)
class Generation:
    slot:int


class Recipient:
    """Only subscriptions are held here, never a list of remote work."""
    def __init__(self):
        self._active=set()
        self._lock=Lock()

    def enter(self,slot):
        key=Generation(slot)
        with self._lock:
            self._active.add(key)
        return key

    def remove(self,key):
        with self._lock:
            if key not in self._active:
                return None
            self._active.remove(key)
            return perf_counter_ns()

    def active(self,key):
        with self._lock:
            return key in self._active


def first_read(retired,rule):
    """Two deliberately weak controls for identical first reads."""
    if type(retired) is not bool:
        raise ValueError('missing observation')
    if rule=='uncertain':
        return 33
    if rule=='reset':
        return 1 if retired else 32
    raise ValueError('unknown control')
