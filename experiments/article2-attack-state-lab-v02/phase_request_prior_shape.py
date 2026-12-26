"""Passive refinement using only a method and earlier closed service results.

One instance per verified task version. A lineage is an opaque equality key.
Neither its spelling nor the outcome of an open request is a feature.
"""
from collections import Counter, defaultdict
from typing import NamedTuple

from phase_request_history import ALL, key

VIEWS = ('method', 'code', 'shape', 'joint')
MAX_HISTORY = 3
MIN_COUNT = 10
MIN_FAMILIES = 3


class Call(NamedTuple):
    request: str
    before: str
    method: str
    visible: bool


class Closed(NamedTuple):
    request: str
    after: str
    status: int
    shape: tuple


def form(path):
    """Discard literals. Count nonempty segments and flag a numeric final segment."""
    if type(path) is not str or not path.startswith('/'):
        raise ValueError('invalid path')
    pieces = [p for p in path.partition('?')[0].partition('#')[0].split('/') if p]
    return len(pieces), int(bool(pieces) and pieces[-1].isascii() and pieces[-1].isdigit())


class History:
    def __init__(self):
        self.open = None
        self.last = -1
        self.past = {}
        self.retired = set()
        self.seen = set()

    def begin(self, tick, calls):
        if (type(tick) is not int or tick <= self.last or self.open is not None
                or type(calls) is not tuple or not calls):
            raise ValueError('invalid cut')
        pending = {}
        result = []
        for c in calls:
            if (type(c) is not Call or not key(c.request) or not key(c.before)
                    or c.method not in ('GET','POST') or type(c.visible) is not bool
                    or c.request in self.seen or c.request in pending
                    or c.before in self.retired):
                raise ValueError('invalid call')
            pending[c.request] = c
            result.append((c.method, self.past.get(c.before, ()) if c.visible else ()))
        self.last, self.open = tick, pending
        self.seen.update(pending)
        return tuple(result)

    def close(self, results):
        if (self.open is None or type(results) is not tuple or len(results) != len(self.open)):
            raise ValueError('incomplete group')
        left = dict(self.open)
        groups = defaultdict(list)
        successor = {}
        children = set()
        for row in results:
            if (type(row) is not Closed or not key(row.request) or not key(row.after)
                    or row.request not in left or row.after in self.retired):
                raise ValueError('invalid link')
            c = left.pop(row.request)
            if c.visible:
                if (type(row.status) is not int or not 100 <= row.status <= 599
                        or type(row.shape) is not tuple or len(row.shape) != 2
                        or not all(type(x) is int and x >= 0 for x in row.shape)
                        or row.shape[1] > 1 or row.shape == (0,1)):
                    raise ValueError('invalid observation')
                record = (c.method, row.status, row.shape)
            else:
                record = None
            groups[c.before].append(record)
            if row.after != c.before:
                if (c.before in successor or row.after in children or row.after in self.past):
                    raise ValueError('nonunique continuation')
                successor[c.before] = row.after
                children.add(row.after)
        # Multiple records or a simultaneous rotation chain do not imply
        # any particular within-group order. Discard that line's context.
        new = {}
        visited = 0
        for start in groups.keys() - children:
            name, records = start, []
            while name in groups:
                records.extend(groups[name])
                visited += 1
                if name not in successor:
                    break
                name = successor[name]
            previous = self.past.get(start, ())
            new[name] = ((previous + tuple(records))[-MAX_HISTORY:]
                         if len(records) == 1 and records[0] is not None else ())
        if visited != len(groups):
            raise ValueError('cyclic links')
        self.retired.update(successor)
        for name in successor:
            self.past.pop(name, None)
        self.past.update(new)
        self.open = None


def descriptions(context):
    method, history = context
    for v in VIEWS:
        used = tuple((m, status if v in ('code','joint') else None,
                      shape if v in ('shape','joint') else None)
                     for m, status, shape in history)
        yield tuple((v, method, used[i:]) for i in range(len(used)))


def train(examples):
    tables = defaultdict(Counter)
    families = defaultdict(set)
    for context, label, family in examples:
        for keys in descriptions(context):
            for k in keys:
                tables[k][label] += 1
                families[k].add(family)
    return {k:tuple(c[i] for i in range(6)) for k,c in tables.items()
            if c.total() >= MIN_COUNT and len(families[k]) >= MIN_FAMILIES}


def votes(table, context):
    for keys in descriptions(context):
        counts = next((table[k] for k in keys if k in table), None)
        if not counts or counts.count(max(counts)) != 1:
            yield 0, -1
        else:
            top = max(counts)
            yield 1 << counts.index(top), 100 * top // sum(counts)


def calibrate(table, validation):
    errors = [Counter() for _ in VIEWS]
    totals = Counter()
    for context, label, _ in validation:
        totals[label] += 1
        for counter, (bit, pct) in zip(errors, votes(table, context), strict=True):
            if bit and bit != 1 << label:
                counter[label, pct] += 1
    if set(totals) != set(range(6)):
        raise ValueError('missing validation phase')
    return tuple(next((t for t in range(50,101) if all(
        20 * sum(n for (phase,p),n in counts.items() if phase == q and p >= t)
        <= total for q,total in totals.items())), 101) for counts in errors)


def refine(table, thresholds, context, mask):
    """A forced singleton must be a member of the original proper subset."""
    if type(mask) is not int or not 1 <= mask <= ALL:
        raise ValueError('bad mask')
    if mask == ALL or mask.bit_count() == 1 or not context[1]:
        return (mask,) * len(VIEWS)
    return tuple(bit if pct >= t and bit & mask else mask
                 for t,(bit,pct) in zip(thresholds, votes(table, context), strict=True))
