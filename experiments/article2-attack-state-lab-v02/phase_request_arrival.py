"""Immediate, passive phase estimate per arrival, including tied clock groups.

One serialized adapter per authenticated pair of tasks. It supplies previously
confirmed service bindings and separate closing records. No role, next call,
end-of-group marker, phase annotation or current response is an input.
A receipt concerns one earlier opening, not authority to act.
"""
from typing import NamedTuple

from phase_request_direct import DirectHistory, adjusted
from phase_request_handler_history import COUNT, OPEN
from phase_request_opening_line import Retained
from phase_request_opening_scope import _valid, outcome
from phase_request_two_lines import ALL, DEPTH, GAP, METHOD, status_ok
from phase_request_worker_history import Call, Result, Seen, key, operation


class Estimate(NamedTuple):
    current: int
    safe: int
    plain: int


EMPTY = Estimate(ALL, ALL, ALL)


class Arrival:
    """Issue once on arrival. Reconcile only the closed group at the next tick."""

    def __init__(self, model):
        self.tracker = DirectHistory(model)
        self.kept = Retained()
        self.pending = None
        self.broken = False
        self._closed = []
        self._proofs = {}

    def _stop(self):
        self.broken = True
        self.pending = None
        self._proofs.clear()
        return EMPTY

    def _commit(self):
        t = self.tracker
        if not self._closed:
            return
        calls,results,rows = zip(*self._closed)
        t.pending = calls
        t.reconcile(calls,results)
        if any(t.live[name][0] != lane for name,lane in self._lanes.items()):
            raise ValueError('inconsistent line at closure')
        self.kept.close_checked(t.tick,rows)
        self._closed.clear()

    def _open(self, at, q, receipts, notice):
        self._commit()
        t = self.tracker
        # The inherited intake validates prior receipts and clock notices.
        # Only this single call is known. Its estimated span is computed below.
        t._register(at,(q,),receipts,notice)
        self._lanes = {name:entry[0] for name,entry in t.live.items()}
        self._histories = [past if 0 < at-last <= GAP else ()
                           for past,last in zip(t.past,t.last)]
        self._verbs = [set(),set()]
        self._retired = set()
        self._complete = True
        self._proofs.clear()

    def _predict(self, q, at, change, proof):
        t = self.tracker
        entry = t.live.get(q.before)
        if entry is None:
            self._complete = False
        else:
            lane = entry[0]
            self._verbs[lane].add(q.method)
        if entry is not None and entry[3]:
            past,span,transfer = t._view(q,lane,at)
            history = past if at-t.last[lane] <= GAP else ()
            if not self._complete or len(self._verbs[lane]) != 1:
                span = None
            if (span is None or any(prev[2][0]==lane for prev in self._closed)):
                transfer = False
            vote = t._infer(q,history,span,transfer)
            current = adjusted(vote,q,at,lane,self.kept,change)[0]
            # A later arrival can disable the unique-transfer test, or it
            # can also suppress the duration test. Neither may affect current.
            alternatives = current
            if transfer:
                vote = t._infer(q,history,span,False)
                alternatives |= adjusted(vote,q,at,lane,self.kept,change)[0]
            if span is not None:
                vote = t._infer(q,history,None,False)
                alternatives |= adjusted(vote,q,at,lane,self.kept,change)[0]
            return Estimate(current,alternatives,current)
        if (entry is None and proof is not None and self._proofs.get(q.before) is proof
                and q.method=='GET' and q.kind):
            lane = self._lanes[q.before]
            history = self._histories[lane]
            if history and history[-1]==(1,1,q.service*COUNT+OPEN):
                result = t.model.infer(history,q.method,q.service,q.kind)[1]
                if result.bit_count()==1:
                    return Estimate(result,result,ALL)
        return EMPTY

    def begin(self, at, call, receipts=(), *, notice=None, change=None, proof=None):
        """One opaque current call, no knowledge of the rest of the group."""
        t = self.tracker
        if (self.broken or self.pending is not None or type(at) is not int or at<t.tick
                or at<0 or type(call) is not Call or not key(call.before) or not key(call.token)
                or not operation(call.method,call.service,call.kind)
                or call.token in t.seen or type(receipts) is not tuple
                or (change is not None and (not _valid(change) or change.received>=at))):
            return self._stop()
        try:
            if at>t.tick:
                self._open(at,call,receipts,notice)
            else:
                if receipts or notice is not None or len(self._closed)>=4096:
                    return self._stop()
                t.seen.add(call.token)
            if (call.before in t.retired or call.before in self._retired or
                    (call.before not in self._lanes and len(self._lanes)>=2)):
                return self._stop()
            mask = self._predict(call,at,change,proof)
            self.pending = call
            return mask
        except ValueError:
            return self._stop()

    def close(self, result, witness=None):
        """An opening receipt is valid only for the next operation of its line."""
        q = self.pending
        if (self.broken or q is None or type(result) is not Result or not key(result.token)
                or q.token!=result.token or not key(result.after)
                or (witness is not None and type(witness) is not bool)
                or (result.status is not None and not status_ok(result.status))
                or type(result.joined) is not bool):
            self._stop()
            return None
        self.pending = None
        lane = self._lanes.pop(q.before,None)
        if lane is None:
            lane = len(self._lanes)
        if (result.after in self._lanes or result.after in self.tracker.retired
                or result.after in self._retired):
            self._stop()
            return None
        self._lanes[result.after] = lane
        rotated = q.before!=result.after
        self._proofs.pop(q.before,None)
        if rotated:
            self._retired.add(q.before)
        event = outcome(q.method,q.kind,result.status,witness=witness,rotated=rotated)
        row = lane,q.method,q.service,event,q.kind,witness,rotated,result.status
        self._closed.append((q,result,row))
        mark = 0 if result.status is None else 1 if 200<=result.status<300 else 2
        item = METHOD[q.method],mark,q.service*COUNT+q.kind
        self._histories[lane] = (*self._histories[lane],item)[-DEPTH:]
        if rotated and q.method=='POST' and q.kind==OPEN and mark==1 and witness is not False:
            proof = self._proofs[result.after] = object()
            return proof
        return None
