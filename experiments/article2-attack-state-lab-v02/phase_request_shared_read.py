"""Passive two-task order evidence. No purpose or incident label is inferred here.

Keys are local opaque equality classes. Feed only already received acknowledgments.
The binding and the order of acknowledgments must be verified by the adapter.
Use a fresh ledger for each pair of serialized tasks. The order of ordinary reads
does not by itself establish the intentions of either client.
"""
from typing import NamedTuple
from phase_request_handler_history import CATALOG, OPEN, UNKNOWN

EXACT, SERVICE, ANY_TIME = 1, 2, 4


class Call(NamedTuple):
    method: str
    service: int
    kind: int
    item: int | None


class Pending(NamedTuple):
    call: Call
    status: int | None


def opened(current, at, call, success, changed):
    if call.method == 'POST' and call.kind in (OPEN, UNKNOWN):
        return (call.service, at) if call.kind == OPEN and success and changed else None
    return None if changed else current


def keys(call):
    if call.kind == CATALOG and call.method == 'GET':
        yield (call.service, None)
        if call.item is not None:
            yield (call.service, call.item)


def evidence(current, other, call, at, index):
    """For a fixed opening, read-order predicates are monotone in last receipt time.

    index 0 is the earliest possible last receipt and 1 is the latest.
    The adapter has already excluded all receipts at or beyond this cut.
    """
    if (current is None or call.kind != CATALOG or call.method != 'GET'
            or current[0] != call.service or at <= current[1]):
        return 0
    start = current[1]
    result = 0
    for key in keys(call):
        last = other.get(key, (-1,-1))[index]
        if last >= at:
            raise ValueError('receipt not strictly before decision')
        if key[1] is None:
            if last > start:
                result |= SERVICE
        elif last >= 0:
            result |= ANY_TIME
            if last > start:
                result |= EXACT
    return result


class Bound:
    """Two known lines. Reads and openings become visible on receipt only."""
    def __init__(self):
        self.opening = [None,None]
        self.reads = [{},{}]
        self.last = -1

    def returned(self, line, at, call, status, changed):
        if line not in (0,1) or at < self.last:
            raise ValueError('invalid delivery order')
        self.last = at
        self.opening[line] = opened(self.opening[line],at,call,status==200,changed)
        if status == 200:
            for key in keys(call):
                self.reads[line][key] = at,at

    def observe(self, line, at, call):
        if at <= self.last:
            raise ValueError('current group still open')
        if line is None:
            return 0
        if line not in (0,1):
            raise ValueError('unknown line')
        return evidence(self.opening[line],self.reads[1-line],call,at,0)


def replace(pair,i,value):
    return (pair[0],value) if i else (value,pair[1])


def merge(dest,key,records):
    """Combine paths only if openings and both pending calls are identical.

    Preserve per-object extrema, including absence. No conjunction of two
    different existential observations is used to infer a guaranteed match.
    """
    if key not in dest:
        dest[key] = records
        return
    merged = []
    for left,right in zip(dest[key],records,strict=True):
        if left is right:
            merged.append(left)
            continue
        joint = {}
        for obj in left.keys() | right.keys():
            lo,hi = left.get(obj,(-1,-1))
            x,y = right.get(obj,(-1,-1))
            joint[obj] = min(lo,x),max(hi,y)
        merged.append(joint)
    dest[key] = tuple(merged)


class Unbound:
    """No request identities. Branch only over idle lines, reconcile on return.

    Higher-level adapters must discard the stream after an inconsistent event.
    The second update is separate to keep the current response unavailable.
    """
    def __init__(self):
        self.paths = {((None,None),(None,None)): ({},{})}
        self.last = -1
        self.current = None

    def _time(self,at):
        if self.current is not None or not self.paths or at <= self.last:
            raise ValueError('out of order or unresolved operation')
        self.last = at

    def begin(self,at,call):
        self._time(at)
        choices = []
        must,may = 7,0
        for (opening,pending),seen in self.paths.items():
            for i in (0,1):
                if pending[i] is not None:
                    continue
                must &= evidence(opening[i],seen[1-i],call,at,0)
                may |= evidence(opening[i],seen[1-i],call,at,1)
                choices.append((i,opening,pending,seen))
        if not choices:
            raise ValueError('both lines busy')
        self.current = call,choices
        return must,may

    def closed(self,status):
        if self.current is None:
            raise ValueError('no pending prediction')
        call,choices = self.current
        self.current = None
        self.paths = {}
        for i,opening,pending,seen in choices:
            key = opening,replace(pending,i,Pending(call,status))
            merge(self.paths,key,seen)

    def returned(self,line,at,status):
        self._time(at)
        if line not in (0,1):
            raise ValueError('unknown line')
        old,self.paths = self.paths,{}
        for (opening,pending),seen in old.items():
            ticket = pending[line]
            if ticket is None or ticket.status not in (status,None):
                continue
            call = ticket.call
            success = ticket.status == 200
            # A missing service status cannot be supplied by a later client reply.
            changed = call.method == 'POST' and call.kind == OPEN and success
            new = opened(opening[line],at,call,success,changed)
            key = replace(opening,line,new),replace(pending,line,None)
            if success and call.kind == CATALOG:
                reads = dict(seen[line])
                for k in keys(call):
                    reads[k] = at,at
                seen = replace(seen,line,reads)
            merge(self.paths,key,seen)
        if not self.paths:
            raise ValueError('incompatible response')
