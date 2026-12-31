"""Passive supplement to 405 for one sequential, enrolled job.

The transport witness is independent of the recorded response code. In
this service a response excludes transport failure (0), and only a call
to an inactive service can return 409 on D/C/X. Every change of the active
service advances a non-recycled revision. Thus an unchanged snapshot naming
the actual executor across the read and through pause, with delivery proven,
rules out both codes. No particular success code, role or purpose follows.
"""
from phase_attempt_window405 import ACCESS, AttemptWindow, eligible


class Lease:
    """Keep 405 intact; a second lower bound can survive an obscured read."""

    def __init__(self, epoch):
        self._base = AttemptWindow(epoch)
        self._first = self._last = self._witness = None
        self._consistent = True
        self._done = False

    def revoke(self):
        self._base.revoke()
        self._consistent = False
        self._first = self._witness = None

    def _observe(self, stamp):
        # A missing sample does not contradict a pair of enclosing snapshots.
        if stamp is None or not self._consistent:
            return
        if (type(stamp) is not tuple or len(stamp) != 2 or type(stamp[0]) is not int
                or stamp[0] < 0 or type(stamp[1]) is not str or not stamp[1].strip()
                or stamp[1] == 'registry'):
            self._consistent = False
            return
        if self._last is not None and (stamp[0] < self._last[0] or
                                       stamp[0] == self._last[0] and stamp != self._last):
            self._consistent = False
        self._last = stamp

    def completed(self, rank, op, status, sent, back, site, before, after, delivered):
        base = self._base
        base.completed(rank, op, status, sent, back)
        if not base.live or self._done or not self._consistent:
            return
        self._observe(before)
        self._observe(after)
        if op == 'G':
            # G's snapshots are registry observations, not the response body.
            if type(site) is not str or site != 'registry':
                self._consistent = False
            return
        if self._first is None:
            self._first = sent
        self._witness = None
        if (self._consistent and status is None and delivered is True
                and before is not None and before == after
                and type(site) is str and site == before[1]):
            self._witness = before

    def pause(self, t, limit, epoch, current):
        base = self._base
        # 405 validates the epoch, clock, group shape and call numbering.
        # Save its observed read status before pause consumes the group.
        repeated = len(base.group) == 2
        code = base.group[0] if base.group else None
        original = base.pause(t, limit, epoch)
        if not base.live or self._done:
            return None
        self._observe(current)
        proof = self._consistent and self._witness is not None and current == self._witness
        self._witness = None
        if original is not None:
            self._done = True
            return original
        if not self._consistent or not repeated:
            return None
        if code == 409 or (code is None and not proof):
            self._first = None
        elif (code != 0 and base.wake is not None and self._first is not None
              and eligible(base.wake - self._first, limit, epoch)):
            self._done = True
            return ACCESS
        return None

    def resume(self, t):
        self._base.resume(t)
