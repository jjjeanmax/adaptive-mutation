"""Evaluate the frozen phase model with bounded integer dispatch.

No new features or labels. The adapter supplies the same validated history
as PathModel. Every feature is in [-1, 12]. Service identifiers themselves
never index a table. Fallback paths use the full two-task observer.
"""
from functools import lru_cache
from operator import itemgetter

from phase_request_path_model import PathModel, feature
from phase_request_task_intake import (TaskModel, UNKNOWN, key, operation, COUNT)
from phase_request_two_lines import winner, apply
from phase_request_unique_queue import UniqueQueue
from phase_request_task_counts import Prefix, rows
from phase_request_task_sources import Observation
from phase_request_queue_counts import Admission


def compile_tree(model):
    """Collapse identical decisions and runs of the same integer test.

    Validate before folding. Indices always go forward in the input, so
    each child has a canonical index by the time its parent is visited.
    The final slot in a dispatch table is the -1 sentinel (missing lag).
    """
    TaskModel(model)
    table = model['phase']
    nodes = []
    canonical = {}
    alias = [None] * len(table)
    for k in reversed(range(len(table))):
        row = table[k]
        i = row[0]
        if i < 0:
            vote = winner(row[1:])
            node = (-1, (apply(vote, model['threshold']), apply(vote, 81)))
        else:
            _,cut,left,right = row
            jumps = []
            for v in (*range(13), -1):
                child = alias[left if 2*v <= cut else right]
                test, branch = nodes[child]
                jumps.append(branch[v] if test == i else child)
            if min(jumps)==max(jumps):
                alias[k] = jumps[0]
                continue
            node = i, tuple(jumps)
        alias[k] = canonical.setdefault(node, len(nodes))
        if alias[k] == len(nodes):
            nodes.append(node)
    return tuple(nodes), alias[0]


_verb = itemgetter(0)
_status = itemgetter(1)


class DispatchModel(PathModel):
    """The cache never spans observers. Retain all 48 prior observations."""
    def __init__(self, model):
        nodes, root = compile_tree(model)

        @lru_cache(maxsize=16384)
        def walk(history,verb,service,kind):
            if not kind and not any(row[2]%COUNT for row in history[-4:]):
                return UNKNOWN
            codes = verbs = None
            i,branch = nodes[root]
            while i >= 0:
                if i == 29:
                    if verbs is None:
                        verbs = tuple(map(_verb, history[-12:]))
                    v = verbs.count(1)
                elif 30 <= i <= 32:
                    if codes is None:
                        codes = tuple(map(_status, history[-12:]))
                    v = codes.count(i-30)
                elif i == 1:
                    v = 0
                    for row in reversed(history):
                        if row[0] != verb:
                            break
                        v += 1
                        if v == 4:
                            break
                elif i == 2:
                    v = 0
                    for row in reversed(history):
                        if row[2]//COUNT != service:
                            break
                        v += 1
                        if v == 6:
                            break
                elif i == 21:
                    # Third most recent run. With binary verbs its value
                    # equals the latest verb iff two switches exist.
                    v = -1
                    switches = 0
                    for row in reversed(history):
                        if switches == 0:
                            recent = row[0]
                            switches = 1
                        elif row[0] != recent:
                            recent = row[0]
                            switches += 1
                            if switches == 3:
                                v = recent
                                break
                else:
                    v = feature(i,history,verb,service,kind)
                i,branch = nodes[branch[v]]
            return branch
        self.walk = walk


class DispatchQueue(UniqueQueue):
    """Direct singleton registration, delegating every other case unchanged."""
    singles = 0

    def issue_at(self, at, group, proof, sample, *, sent, decision):
        if (not self.reason and not self.pending and len(self.states)==1
                and type(group) is tuple and len(group)==1
                and type(at) is int and at>self.tick
                and type(sent) is type(decision) is int and type(sample) is Admission
                and type(sample.arrived) is int and 0<=sent<=sample.arrived<decision
                and sample.jobs is self.jobs and type(sample.totals) is tuple
                and len(sample.totals)==2 and type(sample.totals[0]) is int
                and type(sample.totals[1]) is int and sample.totals in ((1,0),(0,1))
                and type(sample.requests) is frozenset and len(sample.requests)==1):
            q = group[0]
            state = next(iter(self.states))
            if ((proof is None or (
                    type(proof) is Prefix and proof.jobs is self.jobs
                    and type(proof.through) is int and proof.through==self.tick
                    and type(proof.arrived) is int and self.tick<=proof.arrived<at
                    and type(proof.totals) is tuple and len(proof.totals)==2
                    and type(proof.totals[0]) is type(proof.totals[1]) is int
                    and proof.totals==(state[0].revision,state[1].revision)
                    and sum(proof.totals)==len(self.seen)))
                    and type(q) is Observation and key(q.request)
                    and next(iter(sample.requests)) is q.request
                    and q.request not in self.seen and operation(q.method,q.service,q.kind)
                    and (q.claim is self.jobs[0] or q.claim is self.jobs[1])
                    and (q.endpoint is self.jobs[0] or q.endpoint is self.jobs[1])):
                lane = sample.totals[1]
                if q.claim is not q.endpoint or q.claim is self.jobs[lane]:
                    self.singles += 1
                    self.fast_groups += 1
                    self.fast_lanes = (lane,)
                    self.admission = sample
                    self.seen.add(q.request)
                    self.tick,self.pending = at,group
                    h = state[lane]
                    view = None if h.updated<0<=state[1-lane].updated else rows(h,at)
                    return (self.model.infer(view,q.method,q.service,q.kind),)
        return super().issue_at(at,group,proof,sample,sent=sent,decision=decision)
