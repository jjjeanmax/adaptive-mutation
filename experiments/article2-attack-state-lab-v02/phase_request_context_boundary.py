"""Configuration-specific context boundaries for passive estimators.

The adapter must verify the meaning of the conflict code, delivery clock
and one configuration transition per observation period. Never infer
incident intent from a notice or a conflict. Pending returns still matter.
"""
from typing import NamedTuple

from phase_request_interrupted import Interrupted
from phase_request_order_bands import OrderHistory
from phase_request_prior_access import PriorAccess
from phase_request_two_lines import append, status_ok, DEPTH, GAP


class Lane(NamedTuple):
    history: tuple = ()
    last: int = -1
    pending: int = 0
    conflict: int = -1
    tail: int = 0


def truncate(line,completed):
    if line.conflict < completed:
        return line
    return Lane(line.history[-line.tail:] if line.tail else (),line.last,line.pending)


class Delimited(OrderHistory):
    """Match serial returns without a current caller label.

    The latest closed conflict and trailing length travel with each
    possible owner. They are never features of the classifier.
    """
    def __init__(self,status_only=False):
        super().__init__()
        self.states = {(Lane(),Lane())}
        self.completed = 0 if status_only else None

    def notice(self,at,ended,received):
        if (self.open is not None or self.reason or self.completed is not None or
                not all(type(v) is int for v in (at,ended,received))
                or not 0<=ended<=received<at or at<=self.last):
            return self.stop('notice')
        # The notice is applied just before the event at this integer tick.
        # The next event may have that tick but may never predate it.
        self.last = at-1
        self.completed = ended
        self.states = {tuple(truncate(line,ended) for line in state) for state in self.states}
        return True

    def closed(self,status):
        if self.open is None or (status is not None and not status_ok(status)):
            return self.stop('status')
        verb,service,successors = self.open
        self.open = None
        mark = 0 if status is None else (1 if 200<=status<300 else 2)
        states = set()
        for state,i,past in successors:
            prev = state[i]
            history = (*past,(verb,mark,service))[-DEPTH:]
            conflict,tail = -1,0
            if status==409:
                conflict = self.last
            elif prev.conflict>=0 and self.last-prev.last<=GAP and prev.tail+1<DEPTH:
                conflict,tail = prev.conflict,prev.tail+1
            row = Lane(history,self.last,status or -1,conflict,tail)
            if self.completed is not None:
                row = truncate(row,self.completed)
            states.add(append(state,i,row))
            if len(states)>self.capacity:
                return self.stop('capacity')
        self.states = states
        return True


class ReturnAware(PriorAccess):
    def __init__(self,spec,*,status_only=False):
        super().__init__(*spec)
        self.tracker = Delimited(status_only)


class WithAlias(Interrupted):
    """One notice per session. A group can finish before the notice arrives.

    For a conflict within a group, keep only rows following its last
    occurrence on the affected line, with no transfer claim for a partly
    discarded group. Live key receipt state remains unchanged.
    """
    def __init__(self):
        super().__init__('notice')
        self.completed = None
        self.conflicts = [None,None]

    def _apply(self):
        if self.completed is None:
            return
        for k,last in enumerate(self.conflicts):
            if last is None:
                continue
            stamp,tail = last
            self.conflicts[k] = None
            if stamp<self.completed:
                continue
            self.past[k] = self.past[k][-tail:] if tail else ()
            self.series[k] = None
            self.interrupted[k] = False
            self.transfer[k] = None

    def issue(self,at,calls,receipts,swaps=frozenset(),*,notice=None):
        if notice is not None:
            if (self.completed is not None or type(notice) is not tuple or len(notice)!=2
                    or not all(type(v) is int for v in (*notice,at))
                    or not 0<=notice[0]<=notice[1]<at):
                self._stop()
            self.completed = notice[0]
            self._apply()
        return super().issue(at,calls,receipts,swaps,notice=notice)

    def close(self,results):
        calls = self.pending
        super().close(results)
        for j,r in enumerate(results):
            alias = r.after
            for q,v in zip(calls[j+1:],results[j+1:],strict=True):
                if q.before==alias:
                    alias = v.after
            k = self.live[alias][0]
            prev = self.conflicts[k]
            if r.status==409:
                self.conflicts[k] = self.tick,0
            elif prev is not None:
                t,d = prev
                self.conflicts[k] = (t,d+1) if d+1<DEPTH else None
        self._apply()
