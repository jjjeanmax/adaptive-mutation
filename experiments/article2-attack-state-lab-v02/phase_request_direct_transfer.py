"""Direct one-shot local counter selection for passive task-phase estimation.

Caller supplies the immutable registration-order tuple produced by a batch.
The service writes exactly once to each selected slot. No external actions.
"""
from phase_request_counter_selection import UNKNOWN
from phase_request_dispatch_tree import DispatchQueue
from phase_request_prior_transfer import PriorTransfer, AMBIGUOUS, CROSS, eligible
from phase_request_relative_span import update, extend
from phase_request_task_counts import append
from phase_request_task_intake import key, status_ok
from phase_request_two_lines import GAP


def valid(pair):
    return (type(pair) is tuple and len(pair)==2
            and type(pair[0]) is int and 0<pair[0]<64
            and type(pair[1]) is int and 0<pair[1]<64)


class OrderedBatch:
    """One serialized consumer. No untrusted replies across the local call."""

    __slots__ = ('names','requests','used')

    def __init__(self, names):
        if type(names) is not tuple or not 1<=len(names)<=4096:
            raise ValueError('request names')
        requests = frozenset(names) if all(map(key,names)) else ()
        if len(requests)!=len(names):
            raise ValueError('request names')
        self.names, self.requests, self.used = names, requests, False

    def choose_and_take(self, owner, names, answers):
        if self.used:
            raise RuntimeError('already used')
        self.used = True
        n = len(self.names)
        if (owner is not self or names is not self.names or type(answers) is not tuple
                or len(answers)!=n or not all(map(valid, answers))):
            answers = (UNKNOWN,)*n
        if n==1:
            return ([answers[0],0],)
        return tuple([answer,0] for answer in answers)


class DirectTransfer(PriorTransfer):
    """Fuse the common one-operation case. Keep the general queue unchanged."""

    def issue_at(self, at, group, proof, sample, *, sent, decision):
        if type(group) is not tuple or len(group)!=1:
            return super().issue_at(at,group,proof,sample,sent=sent,decision=decision)
        result = DispatchQueue.issue_at(self,at,group,proof,sample,sent=sent,decision=decision)
        if self.reason or self.fast_lanes is None:
            self.next_series = (None,None)
            return result
        q, lane = group[0], self.fast_lanes[0]
        series = update(self.series[lane],q.method,at)
        self.next_series = (self.series[0],series) if lane else (series,self.series[1])
        answer = extend(result[0],series)
        if answer[0]==AMBIGUOUS:
            stamp = self.previous[lane]
            if stamp is not None and 0<at-stamp<=GAP and eligible(q,self.jobs[lane]):
                return ((CROSS,answer[1]),)
        return (answer,)

    def close(self, group, witnesses=()):
        if (self.reason or self.fast_lanes is None or len(self.pending)!=1
                or type(group) is not tuple or len(group)!=1
                or type(witnesses) is not tuple or witnesses):
            return super().close(group,witnesses)
        receipt = group[0]
        q = self.pending[0]
        if (type(receipt) is not tuple or len(receipt)!=3
                or not key(receipt[0]) or receipt[0]!=q.request
                or receipt[1] is not None and not status_ok(receipt[1])
                or receipt[2] is not None):
            return super().close(group,witnesses)
        lane = self.fast_lanes[0]
        self.states = (append(next(iter(self.states)),lane,self.tick,q,receipt[1]),)
        self.admission = self.fast_lanes = None
        self.pending = ()
        self.previous[lane] = None
        self.series,self.next_series = self.next_series,None
        return True
