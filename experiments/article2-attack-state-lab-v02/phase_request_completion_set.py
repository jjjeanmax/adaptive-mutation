"""Exact possible phase-tree leaves on a fixed, already bound passive prefix.

The interface assumes a serial task line with a retained verb and service,
and missing class/status fields. No future arrival, actor or phase is read.
"""
from functools import lru_cache

from phase_request_arrival import Arrival, Estimate
from phase_request_direct import adjusted
from phase_request_dispatch_tree import DispatchModel, compile_tree
from phase_request_handler_history import (COUNT, DESCRIBE, CATALOG, OPEN,
                                           FORWARD, READ_REMOTE, UNMAPPED)
from phase_request_path_model import feature
from phase_request_relative_span import extend
from phase_request_two_lines import ALL, GAP, METHOD
from phase_request_worker_history import Result

KINDS = ((DESCRIBE,CATALOG,READ_REMOTE,UNMAPPED),(OPEN,FORWARD,UNMAPPED))
DOMAINS = tuple(sum(1<<k for k in values) for values in KINDS)


def _feasible(success,failure,n4,n12,band4,band12):
    """Band bits are possible success counts for two nested suffixes.

    Conditions on individual status fields are shared with both counts.
    Only the most recent four POSTs can constrain positions beyond lag 12.
    """
    if success & failure:
        return False
    head = (1<<n4)-1
    tail = ((1<<n12)-1)^head
    lo = (success & tail).bit_count()
    hi = n12-n4-(failure & tail).bit_count()
    for first in range((success & head).bit_count(),n4-(failure & head).bit_count()+1):
        if band4 & (1<<first) and band12 & (((1<<(hi-lo+1))-1)<<(first+lo)):
            return True
    return False


def _walk(nodes,root,h,v,service,kind):
    """Unknown codes completed to success/failure, unknown classes by method."""
    n4,n12 = min(4,len(h)),min(12,len(h))
    posts = []
    yes = no = 0
    domains = [1<<kind]
    for j,(verb,mark,key) in enumerate(reversed(h)):
        if verb and len(posts)<4:
            posts.append(j)
        if mark==1:
            yes |= 1<<j
        if mark==2:
            no |= 1<<j
        if j<4:
            domains.append(1<<(key%COUNT) if key%COUNT else DOMAINS[verb])
    leaves = set()

    def visit(node,success,failure,band4,band12,classes):
        i,branch = nodes[node]
        if i<0:
            leaves.add(branch)
            return
        if i in (4,7,10,13,15,16,17,18):
            if i>=15:
                j = posts[i-15] if i-15<len(posts) else None
            else:
                j = (i-4)//3 if (i-4)//3<len(h) else None
            if j is None:
                visit(branch[-1],success,failure,band4,band12,classes)
                return
            bit = 1<<j
            for z,s,f in ((1,success|bit,failure),(2,success,failure|bit)):
                if _feasible(s,f,n4,n12,band4,band12):
                    visit(branch[z],s,f,band4,band12,classes)
            return
        if i in (25,26,27,30,31,32):
            # One draw contributes to both windows and exactly one status.
            width = n4 if i<30 else n12
            possible = band4 if i<30 else band12
            marks = {}
            code = (i-25)%5
            for k in range(width+1):
                if possible & (1<<k):
                    count = (0,k,width-k)[code]
                    next_node = branch[count]
                    marks[next_node] = marks.get(next_node,0)|(1<<k)
            for child,band in marks.items():
                a,b = (band,band12) if i<30 else (band4,band)
                if _feasible(success,failure,n4,n12,a,b):
                    visit(child,success,failure,a,b,classes)
            return
        if i>=33:
            pos,value = divmod(i-33,COUNT)
            if pos>=len(classes):
                visit(branch[0],success,failure,band4,band12,classes)
                return
            bit = 1<<value
            for answer,part in enumerate((classes[pos]&~bit,classes[pos]&bit)):
                if part:
                    rest = classes[:pos]+(part,)+classes[pos+1:]
                    visit(branch[answer],success,failure,band4,band12,rest)
            return
        visit(branch[feature(i,h,v,service,kind)],success,failure,band4,band12,classes)

    visit(root,yes,no,(1<<(n4+1))-1,(1<<(n12+1))-1,tuple(domains))
    return frozenset(leaves)


class CompletionModel(DispatchModel):
    def __init__(self, tree):
        super().__init__(tree)
        nodes,root = compile_tree(tree)
        if any(i>=33+5*COUNT for i,_ in nodes):
            raise ValueError('unsupported lag')

        @lru_cache(maxsize=16384)
        def resolve(h,method,service,kind):
            verb = METHOD[method]
            return frozenset((real,pair)
                             for real in ((kind,) if kind else KINDS[verb])
                             for pair in _walk(nodes,root,h,verb,service,real))
        self.resolve = resolve


class CompletionArrival(Arrival):
    """'current' retains the original response and 'safe' adds completions.

    With recover=True use only a concordant, previously closed opening
    witness, within the service contract of the study. Markers do not
    recover a silently dropped request, assignment, or a whole task.
    """
    def __init__(self, model, *, recover=False):
        if not isinstance(model,CompletionModel) or type(recover) is not bool:
            raise ValueError('completion settings')
        super().__init__(model)
        self.recover = recover

    def close(self,result,witness=None):
        call = self.pending
        if (self.recover and call is not None and type(result) is Result
                and type(witness) is bool and call.method=='POST' and call.kind in (0,OPEN)
                and (call.before!=result.after)==witness
                and (result.status is None or
                     (type(result.status) is int and result.status==(200 if witness else 401)))):
            self.pending = call._replace(kind=OPEN)
            # Canonical representatives of the two marks for this adapter only.
            # The secondary record is not a measurement of the exact status.
            result = result._replace(status=200 if witness else 401)
        return super().close(result,witness)

    def _predict(self,q,at,change,proof):
        observed = super()._predict(q,at,change,proof)
        mask = observed.current
        if mask==ALL:
            return observed
        t = self.tracker
        entry = t.live.get(q.before)
        if entry is None:
            # At equal clocks only a one-use opening witness can authorize
            # this forecast. A complete prefix must retain that opening.
            h = self._histories[self._lanes[q.before]]
            for kind,pair in t.model.resolve(h,q.method,q.service,q.kind):
                mask |= pair[1] if pair[1].bit_count()==1 else ALL
        else:
            lane = entry[0]
            past,span,transfer = t._view(q,lane,at)
            history = past if at-t.last[lane]<=GAP else ()
            if not self._complete or len(self._verbs[lane])!=1:
                span = None
            if span is None or any(prev[2][0]==lane for prev in self._closed):
                transfer = False
            for kind,pair in t.model.resolve(history,q.method,q.service,q.kind):
                vote = extend(pair,span)
                if vote[0]==49 and transfer and q.method=='POST' and kind==FORWARD:
                    vote = 16,vote[1]
                mask |= adjusted(vote,q._replace(kind=kind),at,lane,self.kept,change)[0]
        return Estimate(observed.current,mask,observed.plain)
