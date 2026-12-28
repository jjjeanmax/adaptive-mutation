"""Passive two-task history with client outcomes from strictly earlier ticks.

Only the binary result of a *closed* request is recovered. Silence is never
a failure. Evidence must come from an authenticated adapter in a shared clock
domain. Binding receipts, purpose and incident labels remain separate.
"""
from functools import lru_cache
from typing import NamedTuple

from phase_request_completion_set import CompletionArrival, CompletionModel, _walk
from phase_request_dispatch_tree import compile_tree
from phase_request_handler_history import COUNT, FORWARD, READ_REMOTE
from phase_request_path_model import feature
from phase_request_two_lines import DEPTH, GAP, METHOD
from phase_request_worker_history import key


class Note(NamedTuple):
    token: str
    before: str
    after: str
    returned: int
    received: int
    ok: bool


class _FixedKinds:
    """Hold the observed class coordinates fixed, including code zero."""
    def __init__(self,nodes,h,verb,service,kind):
        self.nodes = nodes
        self.args = h,verb,service,kind

    def __getitem__(self,index):
        i,branch = self.nodes[index]
        while i>=33:
            index = branch[feature(i,*self.args)]
            i,branch = self.nodes[index]
        return i,branch


class MarkModel(CompletionModel):
    """Alternative projection. Vary only the outcome bits in the history."""
    def __init__(self, tree):
        super().__init__(tree)
        nodes,root = compile_tree(tree)

        @lru_cache(maxsize=16384)
        def resolve(h,method,service,kind):
            if not kind and not any(row[2]%COUNT for row in h[-4:]):
                return frozenset(((kind,self.infer(h,method,service,kind)),))
            verb = METHOD[method]
            masked = _FixedKinds(nodes,h,verb,service,kind)
            return frozenset((kind,pair)
                             for pair in _walk(masked,root,h,verb,service,kind))
        self.resolve = resolve


class _Slot(NamedTuple):
    token: str
    before: str
    after: str
    issued: int
    original: int
    reports: int = 0


class EvidenceArrival(CompletionArrival):
    """One trusted stream per task pair. Feed notes once on a new tick.

    The caller releases notes in immutable batches before the first arrival
    at each tick. A late contradiction can affect only subsequent decisions.
    At most DEPTH slots per line can receive corrections. Receipt processing
    and the operational start/stop logic never consume a guessed HTTP code.
    """
    def __init__(self,model,*,forward=False):
        if type(forward) is not bool:
            raise ValueError('forward flag')
        super().__init__(model,recover=True)
        self.forward = forward
        self._slots = [[],[]]
        self._batch = ()
        self.restored = self.relayed = self.conflicts = 0

    def _commit(self):
        if not self._closed:
            return
        t = self.tracker
        grouped = [[],[]]
        for call,result,row in self._closed:
            grouped[row[0]].append((call,result,row[5]))
        prev = tuple(t.last)
        super()._commit()
        for lane,group in enumerate(grouped):
            if not group:
                continue
            slots = self._slots[lane]
            if t.tick-prev[lane]>GAP:
                slots.clear()
            for q,r,w in group:
                mark = 0 if r.status is None else 1 if 200<=r.status<300 else 2
                slots.append(_Slot(q.token,q.before,r.after,t.tick,mark))
            del slots[:-DEPTH]
            if len(slots)!=len(t.past[lane]):
                raise ValueError('history alignment')
            if not self.forward:
                continue
            history = list(t.past[lane])
            tail = group[-len(history):]
            for j,(q,r,w) in enumerate(tail,-len(tail)):
                # joined=True requires a unique successful secondary event
                # corroborated by the remote result. No negative inference.
                kind = FORWARD if q.method=='POST' else READ_REMOTE
                if (r.joined and w is None and q.before==r.after and
                        q.kind in (0,kind) and slots[j].original!=2):
                    if q.kind==0 or slots[j].original==0:
                        self.relayed += 1
                    history[j] = METHOD[q.method],1,q.service*COUNT+kind
                    slots[j] = slots[j]._replace(original=1)
                    if len(group)==1 and q.method=='POST':
                        t.transfer[lane] = t.tick
            t.past[lane] = tuple(history)

    def _open(self,at,q,receipts,notice):
        super()._open(at,q,receipts,notice)
        if not self._batch:
            return
        t = self.tracker
        index = {x.token:(lane,j) for lane,slots in enumerate(self._slots)
                 for j,x in enumerate(slots)}
        updated = {}
        for note in self._batch:
            if (type(note) is not Note or not key(note.token) or not key(note.before)
                    or not key(note.after) or type(note.ok) is not bool
                    or type(note.returned) is not int or type(note.received) is not int
                    or not 0<=note.returned<=note.received<at):
                continue
            where = index.get(note.token)
            if where is None:
                continue
            lane,j = where
            slot = self._slots[lane][j]
            if (slot.before!=note.before or slot.after!=note.after or
                    slot.issued>note.returned or at-t.last[lane]>GAP):
                continue
            bit = 1 if note.ok else 2
            updated[where] = updated.get(where,slot.reports)|bit
        for (lane,j),bits in updated.items():
            slot = self._slots[lane][j]
            if slot.reports==bits:
                continue
            self._slots[lane][j] = slot._replace(reports=bits)
            if (bits|slot.original)==3 and (slot.reports|slot.original)!=3:
                self.conflicts += 1
            if slot.original:
                continue
            mark = bits if bits!=3 else 0
            self.restored += int(mark!=0)
            history = t.past[lane]
            verb,_,code = history[j]
            history = history[:j]+((verb,mark,code),)+history[j+1:]
            self._histories[lane] = t.past[lane] = history

    def begin(self,at,call,receipts=(),*,notice=None,change=None,proof=None,notes=()):
        if (type(notes) is not tuple or
                (notes and type(at) is int and at==self.tracker.tick)):
            return self._stop()
        self._batch = notes
        try:
            return super().begin(at,call,receipts,notice=notice,change=change,proof=proof)
        finally:
            self._batch = ()
