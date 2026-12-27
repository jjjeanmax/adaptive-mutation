"""Passive two-line inference with a veto from a competing task.

Every candidate line remains in the next state. No phase prediction is a
routing or authorization decision. Unseen continuations are an empirical
hypothesis about a workload, not evidence that a task is malicious.
"""
from phase_request_pending_transfer import PendingTransfers, COUNT, GAP, extend, update
from phase_request_prior_transfer import AMBIGUOUS, CROSS
from phase_request_two_lines import ALL
from phase_request_handler_history import FORWARD


NAMES = ('base', 'unrestricted', 'strict', 'last', 'tail', 'validated', 'skip_one')
UNKNOWN = (ALL,)*len(NAMES)
TAIL = 4


def continuation(rows):
    """For each tail: training family count and three nested bitsets."""
    table = {}
    for entry in rows:
        key, n, train, valid, skipped = entry
        if (type(key) not in (tuple,list) or not 1<=len(key)<=TAIL or
                not all(type(x) is int and 0<x<COUNT for x in key) or
                not all(type(x) is int for x in (n,train,valid,skipped)) or
                n<1 or train<=0 or (train|valid|skipped)&1 or
                train|valid != valid or valid|skipped != skipped or
                skipped >= 1<<COUNT or tuple(key) in table):
            raise ValueError('invalid continuation table')
        table[tuple(key)] = n,train,valid,skipped
    return table


def absent(table, history, kind):
    """Whether an alternative lacks support under each of four definitions."""
    if not history or not kind:
        return (False,)*4
    unseen = [True]*3
    tail = tuple(e[2]%COUNT for e in history[-TAIL:])
    last = False
    for size in range(1,len(tail)+1):
        row = table.get(tail[-size:])
        if not row or row[0]<2:
            return last,False,False,False
        for i,v in enumerate(row[1:]):
            if v&(1<<kind):
                unseen[i] = False
        if size==1:
            last = unseen[0]
    return last,*unseen


class CompetingTransfer(PendingTransfers):
    """Return all comparison masks for the same, unmodified pending state."""

    def __init__(self, spec, rows, capacity=256):
        super().__init__(spec,capacity)
        self.rules = continuation(rows)

    def begin(self, at, start, method, service, kind):
        original = super().begin(at,start,method,service,kind)
        if self.reason:
            return UNKNOWN
        base,proposed = original[3:5]
        if proposed!=CROSS or base==proposed:
            return (base,)*len(NAMES)
        allowed = [True]*5
        for state,lane,hist,series in self.pending[3]:
            line = state[lane]
            mask = extend(self.model.infer(hist,method,service,kind),series)[0]
            supported = (mask==AMBIGUOUS and method=='POST' and kind==FORWARD
                         and line.prior==2 and line.stamp<start and 0<at-line.stamp<=GAP)
            if mask==CROSS or supported:
                continue
            allowed[0] = False
            for i,v in enumerate(absent(self.rules,hist,kind),1):
                allowed[i] &= v
            if not any(allowed):
                break
        return (base,proposed,*(proposed if value else base for value in allowed))

    def estimate(self, at, start, method, service, kind):
        """Experimental tail veto. Call close only after recording the answer."""
        return self.begin(at,start,method,service,kind)[4]
