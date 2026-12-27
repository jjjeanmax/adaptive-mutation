"""Passive conditional evidence for q0/q3 from post-open reads.

One history per authenticated, uninterrupted attempt. A separate collector
must validate task ownership and receipt times. A matching profile is not
proof of permission, intent, or an incident. No operational action.
"""
from collections import defaultdict
from typing import NamedTuple

from phase_request_handler_history import OPEN, FORWARD, UNKNOWN, COUNT
from phase_request_two_lines import ALL, DEPTH, GAP, status_ok

BOTH = 1 | 8
ARMS = ('base', 'service', 'objects', 'agreement')


class Access(NamedTuple):
    service: int
    kind: int
    item: int | None


class Trail(NamedTuple):
    site: int
    age: int = 0
    forwarded: bool = False
    reads: tuple = ()


def valid(event):
    return (type(event) is Access and type(event.service) is int and event.service >= 0
            and type(event.kind) is int and 0 <= event.kind < COUNT
            and (event.item is None or
                 (event.kind != UNKNOWN and type(event.item) is int and event.item >= 0)))


def record(trail, method, event, status):
    """Update after closure of ONE action. Reset on a tied group in this task."""
    if (not valid(event) or (status is not None and not status_ok(status))
            or type(method) is not str or method not in ('GET','POST')):
        return None
    if method == 'POST':
        if event.kind == OPEN:
            return Trail(event.service) if status == 200 else None
        if event.kind != FORWARD:
            return None
    elif event.kind in (OPEN, FORWARD):
        return None
    if trail is None or trail.age + 1 >= DEPTH:
        return None
    if method == 'POST':
        return trail._replace(age=trail.age+1, forwarded=True)
    mark = 0 if status is None else 1 if 200 <= status < 300 else 2
    return trail._replace(age=trail.age+1, reads=trail.reads+((event,mark),))


def profiles(trail, method, event):
    """Two nested descriptions. Retain neither positions nor actual object keys."""
    if (trail is None or not valid(event) or method != 'GET'
            or event.kind in (OPEN,FORWARD,UNKNOWN)):
        return None,None
    here = [(e.item,code) for e,code in trail.reads if e.service == event.service]
    marks = {code for _,code in here}
    coarse = (event.kind, int(event.service==trail.site), int(trail.forwarded),
              int(len(here)<len(trail.reads)), *(int(x in marks) for x in range(3)))
    if event.item is None or any(e.item is None for e,_ in trail.reads):
        return coarse,None
    seen = {key for key,_ in here}
    successful = {key for key,code in here if code == 1}
    last = next((code for key,code in reversed(here) if key == event.item), -1)
    return coarse, coarse+(last,min(2,len(seen)),min(2,len(successful)),
                           int(len(seen)<len(here)))


def develop(samples):
    """Require unanimous support across disjoint TRAIN and validation families."""
    data = defaultdict(lambda: [0,0,set(),set()])
    partitions = [set(),set()]
    for split,family,keys,q in samples:
        if split not in ('train','validation') or type(q) is not int or not 0 <= q < 6:
            raise ValueError('development record')
        side = int(split=='validation')
        partitions[side].add(family)
        for key in keys:
            if key is not None:
                row = data[key]
                row[0] |= 1<<q
                row[1] += 1-side
                row[2+side].add(family)
    if partitions[0] & partitions[1]:
        raise ValueError('overlapping families')
    return sorted([list(k),m,n,len(a),len(b)] for k,(m,n,a,b) in data.items()
                  if m in (1,8) and n>=10 and len(a)>=3 and len(b)>=2)


class Evidence:
    def __init__(self, rows):
        self.table = {}
        for key,mask,n,train,val in rows:
            if (len(key) not in (7,11) or any(type(v) is not int for v in key)
                    or tuple(key) in self.table or type(mask) is not int
                    or mask not in (1,8) or any(type(x) is not int for x in (n,train,val))
                    or not n>=train>=3 or n<10 or val<2):
                raise ValueError('profile support')
            self.table[tuple(key)] = mask

    def compare(self, base, possible):
        """One output per arm. Unknown paths must be present in possible."""
        if type(base) is not int or not 1<=base<=ALL:
            return (ALL,)*4
        keep = (base,)*4
        if base & BOTH != BOTH:
            return keep
        votes = set()
        for keys in possible:
            votes.add(tuple(self.table.get(k,base) for k in keys))
        if not votes:
            return keep
        a,b = (next(iter(x)) if len(x)==1 else base for x in map(set,zip(*votes)))
        return base,a,b,a if a==b else base


class Attempt:
    """Independent authenticated lines. Simultaneous reads share the same prefix."""
    def __init__(self):
        self.last = -1
        self.trail = None

    def before(self, at):
        if (type(at) is not int or at<0 or at<=self.last
                or self.last<0 or at-self.last>GAP):
            return None
        return self.trail

    def closed(self, at, group):
        if type(at) is not int or at<0 or at<=self.last:
            self.trail = None
            raise ValueError('non-monotone group')
        self.trail = record(self.before(at),*group[0]) if len(group)==1 else None
        self.last = at
