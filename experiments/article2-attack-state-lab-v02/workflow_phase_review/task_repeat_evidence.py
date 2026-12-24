"""Passive prefix comparisons for a single already grouped case.

Two detectors can share upstream data. A common object does not identify a
particular task, imply a shared purpose, or authorize defensive action.
"""
from dataclasses import dataclass

NONE, NO_KEYS, DIFFERENT, SAME = range(4)


@dataclass(frozen=True)
class Repeat:
    another_alert: bool
    relation: int

    @property
    def detector(self):
        return self.relation != NONE

    @property
    def availability(self):
        return min(self.relation, DIFFERENT)


def compare(first, later):
    """Match typed aliases without comparing them outside the supplied case.

    Each row is (alert ID, detector ID, object) and object is None or
    (entity type, opaque alias). Caller verifies clock and enrollment.
    """
    initial_ids, detectors, original, types = set(), set(), set(), set()
    for alert, detector, obj in first:
        initial_ids.add(alert)
        detectors.add(detector)
        if obj is not None:
            original.add(obj)
            types.add(obj[0])
    if not initial_ids:
        raise ValueError('empty initial observation')
    another = False
    relation = NONE
    for alert, detector, obj in later:
        if alert in initial_ids:
            continue
        another = True
        if detector in detectors:
            continue
        if obj in original:
            return Repeat(True, SAME)
        if obj is not None and obj[0] in types:
            relation = DIFFERENT
        elif relation == NONE:
            relation = NO_KEYS
    return Repeat(another, relation)


def _valid_case(key):
    # Validate both sides before equality: Python equates True, 1 and 1.0.
    return (type(key) is tuple and len(key) == 2
            and all(type(v) is int or (type(v) is str and v.strip()) for v in key))


def at_cut(case, records, decision, *, excluded=frozenset()):
    """Strictly earlier receipts from one organization and case on one clock.

    A row is (case, registered, alert, detector, (type, alias) or None).
    The case is an (organization, incident) pair of integers or nonblank strings.
    Missing sources remain distinct from a recorded lack of agreement.
    Return None if no prefix is observable. No timestamps from other
    clocks, labels or estimates enter this diagnostic.
    """
    if type(decision) is not int or decision < 0:
        raise ValueError('invalid decision time')
    if not _valid_case(case):
        raise ValueError('invalid case key')
    prefix = []
    first = decision
    for key, stamp, alert, detector, obj in records:
        if type(stamp) is not int or stamp < 0:
            raise ValueError('invalid time')
        if stamp >= decision:
            continue
        if not _valid_case(key) or key != case:
            raise ValueError('mixed cases')
        if any(s is None or type(s) not in (str, int) or not str(s).strip() for s in (alert, detector)):
            raise ValueError('missing alert or detector')
        if obj is not None:
            if (type(obj) is not tuple or len(obj) != 2 or
                    not all(isinstance(s, str) and s.strip() for s in obj)):
                raise ValueError('invalid typed identifier')
            if obj in excluded:
                obj = None
        first = min(first, stamp)
        prefix.append((stamp, (alert, detector, obj)))
    if not prefix:
        return None
    return compare((row for at, row in prefix if at == first),
                   (row for at, row in prefix if at > first))
