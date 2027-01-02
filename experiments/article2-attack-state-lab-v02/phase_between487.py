"""Passive use of the already returned value at a cooperative wait.

The event is only a fact of field access. It cannot certify intent.
No stored values, no identity of the accessor, no inspection of frames.
"""
from phase_completed_groups423 import CompletedGroups
from phase_attempt_window405 import AttemptWindow, Limit


class Observed(dict):
    """Instrument the two read interfaces used by both local programs."""
    def __init__(self, value, notify):
        super().__init__(value)
        self._emit = notify

    def _seen(self, key, value):
        if (key == 'session' and type(value) is str and value and
                self._emit is not None):
            notify, self._emit = self._emit, None
            notify()
        return value

    def __getitem__(self, key):
        return self._seen(key, super().__getitem__(key))

    def get(self, key, default=None):
        if key in self:
            return self[key]
        return default


class Between:
    """Bounded-program comparators and an additional horizon-free arm."""
    def __init__(self, max_ns):
        self.epoch = object()
        self.bound = Limit(self.epoch, max_ns)
        self.attempt = AttemptWindow(self.epoch)
        self.items = CompletedGroups(self.epoch, self.bound, self.bound)
        self.latest = None
        self.consumed = False

    def complete(self, i, op, status, effect, returned, sent, back):
        self.attempt.completed(i, op, status, sent, back)
        self.items.completed(i, op, status, effect, returned, back)
        self.latest = (i, op, effect)
        self.consumed = False

    def used(self, i):
        if self.latest != (i, 'O', 'session') or self.consumed:
            return False
        self.consumed = True
        return True

    def pause(self, at):
        opening = self.attempt.pause(at, self.bound, self.epoch)
        code, _, body = self.items.pause(at)
        used = body if body == 8 and self.consumed else None
        self.latest = None
        self.consumed = False
        # The first three arms are conditional on a registered upper bound.
        # The last two only use adjacent completed groups.
        return (opening or code or 0, opening or body or 0,
                opening or (used if body == 8 else body) or 0,
                8 if body == 8 else 0, used or 0)

    def resume(self, at):
        self.attempt.resume(at)
        self.items.resume(at)
