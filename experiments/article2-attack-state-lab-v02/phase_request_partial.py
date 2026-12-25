"""Passive request inference when only completion status codes are missing.

No assumption about the unseen result. The request, object equality and
server lineage must still be known. A mask covers predictions of the fixed
model, not necessarily truth. No action, policy change or access decision.
"""
from collections import deque
from itertools import product
from typing import NamedTuple

from phase_request_history import ALL, HISTORY, Histories, features, query_ok
from phase_request_run import estimate, prior_reads


class Output(NamedTuple):
    possible: int = ALL
    guarded: int = ALL
    reason: str = 'invalid'


def completions(rows, query):
    """One representative per sufficient feature combination.

    rows = (method bit times two, object, failure bit or None). At most 7
    explicit bits (last four symbols, last three POSTs). Remaining GETs
    enter only through a capped count and a Boolean, at most six states.
    """
    n = len(rows)
    explicit = set(range(max(0,n-4),n))
    writes = [i for i,(verb,_,_) in enumerate(rows) if verb == 2]
    explicit.update(writes[-3:])
    prior = set()
    if query.method == 'POST':
        # The previous read run can only matter with fewer than four later writes.
        for i in range(n-1,-1,-1):
            if rows[i][0] == 2:
                if prior or n-i >= 4:
                    break
            else:
                prior.add(i)
                if len(prior)==12:
                    break
    combos = {(0,False): ()}
    explicit_missing = []
    result = []
    for i,(verb,obj,failed) in enumerate(rows):
        result.append((verb+int(bool(failed)),obj))
        if failed is not None:
            continue
        if i in explicit:
            explicit_missing.append(i)
        elif verb == 0 and (i >= n-12 or i in prior):
            for (count,any_bad),indices in tuple(combos.items()):
                state = (min(2,count+int(i >= n-12)),any_bad or i in prior)
                combos.setdefault(state,indices+(i,))
    for indices in combos.values():
        for i in indices:
            result[i] = (1,rows[i][1])
        for bits in product((0,1),repeat=len(explicit_missing)):
            for i,bit in zip(explicit_missing,bits):
                result[i] = (rows[i][0]+bit,rows[i][1])
            yield tuple(result)
        for i in indices:
            result[i] = (0,rows[i][1])


def resolve(model, extra, rows, query):
    """Use a bounded, validated history. No current response is accepted."""
    if not query_ok(query):
        return Output()
    union = 0
    for history in completions(rows,query):
        vector = features(history,query),prior_reads(history,query)
        union |= estimate(model,extra,vector).phases
        if union == ALL:
            break
    if not any(result is not None for _,_,result in rows[-4:]):
        return Output(union,ALL,'missing' if rows else 'first')
    return Output(union,union,'observed')


class PartialHistory:
    """One namespace per collector. Apply each tick as a complete group.

    As in Histories, observed=False requires a valid placeholder status
    (its numeric value is ignored). An unknown binding invalidates the batch.
    """
    def __init__(self, model, extra):
        self.model = model
        self.extra = extra
        self.binding = Histories('lineage')
        self.rows = {}

    def infer(self, tick, q):
        if self.binding.snapshot(tick,q) is None:
            return Output()
        return resolve(self.model,self.extra,tuple(self.rows.get(q.before,())),q)

    def commit(self, tick, group, *, complete):
        self.binding.commit(tick,group,complete=complete)
        if not self.binding.valid:
            return
        for item in group:
            q = item.query
            log = self.rows.setdefault(q.before,deque(maxlen=HISTORY))
            bit = int(not 200 <= item.status < 300) if item.observed else None
            log.append((2*int(q.method=='POST'),q.resource,bit))
            if q.before != item.after:
                self.rows[item.after] = self.rows.pop(q.before)
