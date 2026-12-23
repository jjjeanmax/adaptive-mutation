"""Passive two-job attribution from changes in pending demand.

Only valid for an independently enrolled, complete two-queue batch. Each of
the two jobs reserves exactly one unit, once, at a distinct beneficiary. The
local observer binds keys, resource, source generation and clock before use.
The publisher certifies all arrivals, cancellations and no other consumers.
The observer never receives the actual reservation-to-job mapping.
"""
from .task_acceptance import Finding, number, text
from .task_capacity import AGE

_FIELDS = {'attempts', 'units', 'revision', 'complete', 'windows', 'samples',
           'arrivals', 'cancellations', 'received'}


def _pair(x):
    return type(x) is list and len(x) == 2


def _counts(x):
    return _pair(x) and all(map(number, x))


def _matrix(x):
    return _pair(x) and all(map(_counts, x))


def _batch(keys, units):
    return (_pair(keys) and all(type(k) is list and len(k) == 7 and all(map(text, k)) for k in keys)
            and keys[0][:3] == keys[1][:3] and keys[0][3] != keys[1][3]
            and keys[0][4] == keys[1][4] and keys[0][6] == keys[1][6]
            and _pair(units) and all(map(text, units)) and units[0] != units[1])


def reservation(keys, units, lane, frame, *, tick):
    """Infer a recipient or return an explicit unresolved status.

    All times in ns on one monotonic clock. Strictly interior reservations
    and no order inferred at a tie. Recheck lifetime at use. The frame must
    be withdrawn on revision, completion, loss of coverage or source reset.
    """
    if not (_batch(keys, units) and type(lane) is int and lane in (0, 1)
            and number(tick) and type(frame) is dict and frame.keys() == _FIELDS
            and frame['complete'] is True and type(frame['revision']) is int
            and frame['revision'] == 2 and _batch(frame['attempts'], frame['units'])
            and frame['attempts'] == keys and frame['units'] == units):
        return Finding(None, 'unbound')
    samples = frame['samples']
    windows = frame['windows']
    arrivals, cancellations = frame['arrivals'], frame['cancellations']
    if not (type(samples) is list and len(samples) == 3 and
            all(_pair(s) and number(s[0]) and _counts(s[1]) for s in samples)
            and _matrix(windows) and _matrix(arrivals) and _matrix(cancellations)
            and number(frame['received'])):
        return Finding(None, 'incomplete')
    start, cut, end = (s[0] for s in samples)
    if not (start < cut < end <= frame['received'] < tick < start + AGE
            and all(start < a < b < end and cut not in (a, b) for a, b in windows)):
        return Finding(None, 'unavailable')
    # Conservation of waiting work, per recipient and interval.
    spent = [[samples[j][1][i] + arrivals[j][i] - cancellations[j][i]
              - samples[j+1][1][i] for i in range(2)] for j in range(2)]
    if not all(x >= 0 and y >= 0 and x+y == 1 for x, y in zip(*spent)):
        return Finding(None, 'imbalance')
    # A reservation occurred before the cut iff its beneficiary spent its
    # only unit in interval 0. Check the two possible permutations jointly.
    choices = set()
    for order in ((0, 1), (1, 0)):
        if all((lo < cut if spent[0][u] else cut < hi)
               for (lo, hi), u in zip(windows, order)):
            choices.add(units[order[lane]])
    if len(choices) != 1:
        return Finding(None, 'ambiguous' if choices else 'inconsistent')
    return Finding(choices.pop(), 'conditional', start + AGE)


def exercise_phases(keys, units, lane, frame, destination, hypotheses, *, tick):
    """Map a receiver constraint into the *exercise* phase set.

    A real incident requires separate attribution. Agreement with a queue
    alone never establishes legitimacy, autonomy or a defensive action.
    """
    all_phases = frozenset(('q0', 'q1', 'q2', 'q3', 'q4', 'q5'))
    answer = reservation(keys, units, lane, frame, tick=tick)
    if not (_batch(keys, units) and text(destination) and destination in units
            and type(hypotheses) in (set, frozenset) and hypotheses
            and hypotheses <= all_phases - {'q0'}):
        return all_phases
    if answer.unit is None:
        return frozenset(hypotheses | {'q0'})
    return frozenset({'q0'} if answer.unit == destination else hypotheses)
