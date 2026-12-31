"""One-way lookback for a missing holder. Never feed an inference back."""
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta

from phase_work_item415 import Assignment


@dataclass(frozen=True)
class Alternatives:
    previous: Assignment | None
    recent: Assignment | None
    same_role: Assignment | None


def _unique(values):
    distinct = set(values)
    if len(distinct) == 1:
        return distinct.pop()
    return None


class PriorTakes:
    """One project and one stream. Index only genuine assignments.

    Maintain the trailing second and latest timestamp per item. Deliver a
    whole timestamp at once, asking about gaps before appending observations.
    """
    def __init__(self):
        self._window = deque()
        self._latest = {}
        self._stamp = None

    def advance(self, stamp: datetime, missing: dict, observed: dict):
        if not isinstance(stamp, datetime) or stamp.utcoffset() is None:
            raise ValueError('need absolute time')
        if self._stamp is not None and stamp <= self._stamp:
            raise ValueError('non-increasing timestamp')
        if set(missing) & set(observed):
            raise ValueError('conflicting input')
        if any(role not in ('mapping','validation',None) for role in missing.values()):
            raise ValueError('unknown work type')
        if not all(isinstance(v, Assignment) for v in observed.values()):
            raise ValueError('unbound take')
        self._stamp = stamp
        start = stamp - timedelta(seconds=1)
        while self._window and self._window[0][0] < start:
            self._window.popleft()

        proposals = {}
        for task, role in missing.items():
            previous = [(t, a) for key,(t,a) in self._latest.items() if key != task]
            last_time = max((t for t,_ in previous), default=None)
            recent = {a for _,key,a in self._window if key != task}
            proposals[task] = Alternatives(
                _unique(a for t,a in previous if t == last_time),
                _unique(recent),
                _unique(a for a in recent if a.role == role) if role is not None else None)

        for key, a in observed.items():
            self._latest[key] = stamp, a
            self._window.append((stamp,key,a))
        return proposals
