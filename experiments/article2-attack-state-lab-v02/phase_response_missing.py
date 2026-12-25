"""Passive inference on a complete serial stream with missing response sizes.

Only the change view of the fixed 158B model is supported. A predicted set
covers outputs of that model, not ground truth or the legitimacy of a task.
The server must supply ordered completions, reliable request bindings and
an explicit coverage flag. No actuation, external I/O or identity features.
"""
from functools import lru_cache
from typing import NamedTuple
from phase_response_order import ALL, PROFILE, History, Result, WIDTHS, decide
from phase_response_alignment import AlignedModel

WIDTH = max(WIDTHS)


def changes(edges, equal):
    """Saturate at WIDTH. A single change cannot return to a known size."""
    if type(edges) is not int or edges < 0 or (equal is not None and type(equal) is not bool):
        raise ValueError('bad run')
    return tuple(i for i in range(min(edges, WIDTH)+1)
                 if equal is None or (i != 1 if equal else i != 0))


def extend(prefixes, bit, counts):
    return frozenset((p+(bit,)*n)[-WIDTH:] for p in prefixes for n in counts)


class Run(NamedTuple):
    prefix: frozenset = frozenset({()})
    method: int | None = None
    anchor: int | None = None
    edges: int = 0

    def choices(self):
        if not self.edges:
            return self.prefix
        return extend(self.prefix, self.method, changes(self.edges, None))

    def append(self, method, size):
        if type(method) is not str or method not in ('GET', 'POST') or not (
                size is None or type(size) is int and 0 <= size < 2**63):
            raise ValueError('invalid completion')
        bit = int(method=='POST')
        if self.method != bit:
            return Run(extend(self.choices(), bit, (1,)), bit, size)
        n = min(WIDTH, self.edges+1)
        if size is None:
            return Run(self.prefix, bit, self.anchor, n)
        equal = None if self.anchor is None else self.anchor==size
        return Run(extend(self.prefix, bit, changes(n, equal)), bit, size)


class Observer:
    """One trusted namespace, one contiguous observation period. Never backfills."""
    def __init__(self, model):
        if type(model) is not AlignedModel:
            raise ValueError('expected aligned model')
        table, cutoff = model.tables[0],model.thresholds[0]

        @lru_cache(maxsize=128)
        def one(seq, bit):
            for width in WIDTHS:
                if len(seq) >= width:
                    counts = table.get(seq[-width:]+(bit,))
                    if counts:
                        return decide(counts,cutoff).phases
            return ALL

        self.one = one
        self.transport = History()
        self.runs = {}

    def infer(self, run, method):
        if type(run) is not Run or type(method) is not str or method not in ('GET','POST'):
            return Result(reason='invalid')
        mask = 0
        for seq in run.choices():
            mask |= self.one(seq, int(method=='POST'))
            if mask == ALL:
                break
        return Result(mask or ALL, (), 'unique' if mask.bit_count()==1 else 'unresolved')

    def begin(self, tick, calls, *, profile, complete):
        valid = type(profile) is str and profile==PROFILE
        if self.transport.begin(tick, calls, complete=valid and complete is True) is None:
            self.runs.clear()
            reason = 'invalid_or_gap' if valid else 'unsupported_source'
            return (Result(reason=reason),)*(len(calls) if type(calls) is tuple else 1)
        return tuple(self.infer(self.runs.get(call.before, Run()), call.method)
                     for call in calls)

    def finish(self, completed):
        calls = self.transport.pending
        if not self.transport.finish(completed):
            self.runs.clear()
            return False
        for c,r in zip(calls,completed,strict=True):
            state = self.runs.pop(c.before, Run())
            self.runs[r.after] = state.append(c.method,r.size)
        return True
