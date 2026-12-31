"""Passive evidence from the completed response of a single sequential job.

These additions assume the bounded application in PLAN423. They do not prove
intent. Use a fresh observer per job. Never retain the returned identifiers.
"""
from phase_attempt_window405 import Limit, eligible

_VALUES = {'O': 'session', 'J': 'session', 'C': 'items', 'H': 'ticket'}
_NO_RESULT = '-'


def effect(op, body):
    """Class only. Unexpected or empty responses do not certify success."""
    if type(body) is not dict:
        return _NO_RESULT
    key = _VALUES.get(op)
    if not key:
        return _NO_RESULT
    obj = body.get('capability' if key == 'ticket' else key)
    expected = list if key == 'items' else str
    return key if type(obj) is expected and obj else _NO_RESULT


class _Groups:
    """Track only the uninterrupted suffix and one pending group."""
    def __init__(self, epoch, limit):
        self.epoch, self.limit = epoch, limit
        self.last = self.start = None
        self.group = ''
        self.count = 0
        self.issued = False

    def append(self, code):
        # Three or more calls cannot match an eligible group.
        if len(self.group) < 3:
            self.group += code

    def pause(self, entered, wake):
        group, self.group = self.group, ''
        previous, self.last = self.last, group
        if group != previous or group not in ('C', 'HJ'):
            self.start = entered
            self.count = 0
            self.issued = False
        if group == 'O' and previous == '!':
            return 8
        if group in ('C', 'HJ'):
            self.count += 1
            if (self.start is not None and not self.issued and self.count >= 5
                    and eligible(wake - self.start, self.limit, self.epoch)):
                self.issued = True
                return 16 if group == 'C' else 32
        return None


class CompletedGroups:
    """Observe a job, validating ordering across pauses and individual calls."""
    def __init__(self, epoch, bound, wide):
        if type(epoch) is not object or any(
                type(x) is not Limit or x.epoch is not epoch or
                type(x.max_ns) is not int or x.max_ns <= 0 for x in (bound, wide)
        ) or bound.max_ns > wide.max_ns:
            raise ValueError('inconsistent version')
        self.groups = tuple(_Groups(epoch, x) for x in (bound, wide, bound))
        self.rank, self.at = 0, -1
        self.pause_at = self.wake = None
        self.waiting = self.retired = False

    def revoke(self):
        self.retired = True

    def _check(self, condition):
        if self.retired or not condition:
            self.revoke()
            raise ValueError('incomplete job or invalid measurement')

    def _time(self, t, waiting):
        self._check(self.waiting == waiting and type(t) is int and t > self.at)
        self.at = t

    def completed(self, rank, op, status, result, delivered, returned):
        self._time(returned, False)
        self._check(type(rank) is int and rank == self.rank and type(op) is str
                    and op in tuple('GDCXOHJR') and type(result) is str
                    and (result == '-' or result == _VALUES.get(op))
                    and type(delivered) is bool and (delivered or result == '-')
                    and (status is None or type(status) is int
                         and (status == 0 or 100 <= status <= 599)))
        self.rank += 1
        by_code = op if status == 200 else '!' if op == 'O' and status == 401 else '.'
        observed = op if result != '-' else '!' if op == 'O' and delivered else '.'
        self.groups[0].append(by_code)
        self.groups[1].append(observed)
        self.groups[2].append(observed)

    def pause(self, t):
        self._time(t, False)
        signals = tuple(g.pause(self.pause_at, self.wake) for g in self.groups)
        self.pause_at = t
        self.waiting = True
        return signals

    def resume(self, t):
        self._time(t, True)
        self.wake = t
        self.waiting = False
