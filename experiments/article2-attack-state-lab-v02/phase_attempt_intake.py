"""Queue-time context for defensive triage. No transfer of another task's verdict.

Assumptions: one job per attempt in the observed stream, ordered event times,
trusted identity and complete arrival of the queue, claim, and close events.
The output is a historical review signal, not a phase or authorization.
"""
from typing import NamedTuple


class Note(NamedTuple):
    attempt: tuple
    delay: int
    prior_overlap: tuple
    active_overlap: tuple
    own_change: bool | None
    prior_change: bool | None
    live_change: bool | None
    review: bool | None
    automatic_defender_action_authorized: bool = False


def any_known(xs):
    if any(v is True for v in xs):
        return True
    return None if any(v is None for v in xs) else False


def key_ok(key):
    return type(key) is tuple and len(key)==2 and all(type(v) is int and v>0 for v in key)


class Intake:
    """One-use event stream. Histories retained for the duration of a closed batch."""
    def __init__(self):
        self.open = set()
        self.seen = {}
        self.changes = {}
        self.notes = {}
        self.last = -1
        self.invalid = False
        self.last_arrival = -1

    def _need(self, ok):
        if not ok or self.invalid:
            self.invalid = True
            raise ValueError('inconsistent or incomplete lifecycle')

    def receive(self, at, name, key, change=None):
        self._need(type(at) is int and at >= 0 and at >= self.last_arrival and key_ok(key))
        self._need(change is None or (type(change) is bool and name == 'change'))
        self._need(name in ('queued','change','active','closed'))
        self.last_arrival = at
        peers = tuple(sorted(x for x in self.open if x[0]!=key[0]))
        if name=='queued':
            self._need(key not in self.seen)
            # No concurrent lifecycle boundaries at the same tick.
            self._need(at > self.last)
            self.seen[key] = (at,peers)
        elif name=='change':
            self._need(key in self.seen and key not in self.changes and change is not None)
            self.changes[key]=(at,change)
            return
        elif name=='active':
            self._need(at > self.last and key in self.seen and key not in self.notes)
            start, prior = self.seen[key]
            def known(k):
                arrival,value = self.changes.get(k,(at,None))
                return value if arrival < at else None
            mine = known(key)
            earlier = any_known([known(k) for k in prior])
            live = any_known([known(k) for k in peers])
            note = Note(key,at-start,prior,peers,mine,earlier,live,any_known([mine,earlier]))
            self.open.add(key)
            self.notes[key] = note
            self.last=at
            return note
        else:
            self._need(at > self.last and key in self.open)
            self.open.remove(key)
        self.last = at
