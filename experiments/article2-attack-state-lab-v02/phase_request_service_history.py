"""Passive task history for resolving a completely open set of phases.

Use one instance per authenticated (session, task, version). The caller
attests lineage, time and provenance. Observations from a completed group
can change future predictions only. No actuation.
"""
from collections import Counter, defaultdict
from typing import NamedTuple

from phase_request_history import ALL, key
from phase_request_series import Intake, Link
from phase_request_restored import Hint, identity

NAMES = ('code', 'service', 'joint', 'object')
DEPTH = 6


class Context(NamedTuple):
    method: str
    tail: tuple = ()  # (method, status, same service as open request)
    previous: tuple = ()  # method and status on the same object
    distance: int = 0


class Track:
    def __init__(self):
        self.tail = ()
        self.objects = {}
        self.n = 0

    def observe(self, field, method, status):
        service = field.service
        self.n += 1
        self.tail = (*self.tail, (method, status, service))[-DEPTH:]
        if type(field) is Hint:
            self.objects.pop(service, None)
        else:
            self.objects.setdefault(service, {})[field.query.resource] = (method, status, self.n)

    def context(self, field, method):
        tail = tuple((m, s, h == field.service) for m,s,h in self.tail)
        item = None
        if type(field) is Intake:
            item = self.objects.get(field.service, {}).get(field.query.resource)
        if item is None:
            return Context(method, tail)
        return Context(method, tail, item[:2], self.n + 1 - item[2])


def descriptions(ctx):
    """No literal service or object ID, actor, time, or current response."""
    for name in NAMES:
        if name == 'object' and not ctx.previous:
            continue
        past = ctx.tail
        if name == 'code':
            past = tuple((m, status) for m,status,_ in past)
        elif name == 'service':
            past = tuple((m, same) for m,_,same in past)
        previous = ctx.previous if name == 'object' else ()
        for offset in range(len(past)):
            yield name, ctx.method, previous, past[offset:]


def fit(train, validation):
    """Per-suffix support and exact empirical agreement on two distinct splits."""
    fields = {}
    families = defaultdict(set)
    for ctx, q, family in train:
        if type(q) is not int or not 0 <= q < 6:
            raise ValueError('bad development label')
        for k in descriptions(ctx):
            row = fields.setdefault(k, [0,0,0,0])
            row[0] += 1
            row[1] |= 1 << q
            families[k].add(family)
    for ctx, q, _ in validation:
        if type(q) is not int or not 0 <= q < 6:
            raise ValueError('bad development label')
        for k in descriptions(ctx):
            if k in fields:
                fields[k][2] += 1
                fields[k][3] |= 1 << q
    return {k:(train_mask, n, len(families[k]), v)
            for k,(n,train_mask,v,test_mask) in fields.items()
            if n>=10 and len(families[k])>=3 and v and train_mask==test_mask
            and train_mask.bit_count()==1}


def select(table, context):
    values = {}
    for k in descriptions(context):
        if k[0] not in values and k in table:
            values[k[0]] = table[k][0]
    return tuple(values.get(k,ALL) for k in NAMES)


def refine(table, context, checked, *, unresolved):
    """The base observer certifies that *every* possible answer is ALL."""
    if type(checked) is not int or not 1<=checked<=ALL:
        return ALL
    if checked!=ALL or unresolved is not True:
        return checked
    return select(table,context)[2]


class History:
    """Archive adapter and streaming owner for the same validated event order."""

    def __init__(self):
        self.rows = {}
        self.seen = set()
        self.closed = set()
        self.pending = None
        self.valid = True
        self.last = -1

    def _stop(self):
        self.valid = False
        self.pending = None
        self.rows.clear()
        return False

    def begin(self, tick, fields, *, complete):
        size = len(fields) if type(fields) is tuple and fields else 1
        empty = (Context(''),) * size
        if (not self.valid or self.pending is not None or complete is not True
                or type(tick) is not int or tick<=self.last or type(fields) is not tuple
                or not 1<=len(fields)<=4096 or len(self.seen)+size>65536):
            self._stop()
            return empty
        pending = {}
        owners = Counter()
        for field in fields:
            if type(field) not in (Intake,Hint):
                self._stop()
                return empty
            try:
                request,before = identity(field)
            except ValueError:
                self._stop()
                return empty
            if request in self.seen or request in pending or before in self.closed:
                self._stop()
                return empty
            method = field.query.method if type(field) is Intake else field.method
            pending[request] = (before,field,method)
            owners[before] += 1
        self.pending = pending
        self.seen.update(pending)
        self.last = tick
        return tuple(self.rows[before].context(field,method)
                     if owners[before]==1 and before in self.rows else Context(method)
                     for before,field,method in pending.values())

    def close(self, links, status, *, verified):
        if (not self.valid or self.pending is None or verified is not True
                or type(status) is not dict or not status.keys()<=self.pending.keys()
                or type(links) is not tuple or len(links)!=len(self.pending)):
            return self._stop()
        groups = defaultdict(list)
        moved, children = {}, set()
        for link in links:
            if (type(link) is not Link or not key(link.request) or not key(link.after)
                    or link.request not in self.pending or link.after in self.closed):
                return self._stop()
            before,field,method = self.pending.pop(link.request)
            code = status.get(link.request)
            groups[before].append((field,method,code))
            if before!=link.after:
                if before in moved or link.after in children or link.after in self.rows:
                    return self._stop()
                moved[before] = link.after
                children.add(link.after)
        visited = 0
        for first in groups.keys()-children:
            name, events = first,[]
            while name in groups:
                visited += 1
                events.extend(groups[name])
                if name not in moved:
                    break
                name = moved[name]
            row = self.rows.pop(first,None)
            code = events[0][2]
            if len(events)!=1 or type(code) is not int or not 100<=code<=599:
                row = Track()
            else:
                if row is None:
                    row = Track()
                row.observe(*events[0])
            self.rows[name] = row
        if visited!=len(groups):
            return self._stop()
        self.closed.update(moved)
        self.pending = None
        return True
