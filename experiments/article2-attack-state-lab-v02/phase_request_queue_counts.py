"""Passive two-task attribution with aggregate ingress counts.

Only the counts of this closed admission batch may flow from the queues.
No task labels for individual requests, phase truth or service outcomes.
The supplier must bind the sample to an immutable batch on a common clock.
A projection is exact for each current request. For ambiguous batches the
history retains an overapproximation until the next complete prefix check.
"""
from typing import NamedTuple

from phase_request_task_counts import TaskCounts
from phase_request_task_sources import Observation, UNKNOWN
from phase_request_task_intake import key, valid_job


class Admission(NamedTuple):
    jobs: tuple
    requests: frozenset
    totals: tuple
    arrived: int


def project(jobs, group, totals):
    """Return possible labels per row, or None for an impossible batch.

    Two lanes only. Every unforced row can go to either lane. After forced
    placements, a choice is possible iff that lane has residual capacity.
    """
    if (type(totals) is not tuple or len(totals)!=2
            or any(type(n) is not int or n<0 for n in totals)
            or sum(totals)!=len(group)):
        return None
    left = list(totals)
    fixed = []
    for q in group:
        if (type(q) is not Observation
                or any(j is not None and (not valid_job(j) or j not in jobs)
                       for j in (q.claim,q.endpoint))):
            return None
        which = q.claim if q.claim==q.endpoint else None
        if which is not None:
            left[jobs.index(which)] -= 1
        fixed.append(which)
    if min(left)<0:
        return None
    free = tuple(j for j,n in zip(jobs,left,strict=True) if n)
    return tuple((j,) if j is not None else free for j in fixed)


class QueueCounts(TaskCounts):
    """Single serialized receiver. No waiting for missing admission counts."""
    def issue_at(self, at, group, proof, sample, *, sent, decision):
        self.admission = None
        if type(group) is not tuple or not 1<=len(group)<=4096:
            return super().issue(at,group,proof)
        if (type(sent) is not int or type(decision) is not int or not 0<=sent<=decision
                or (sample is not None and (type(sample) is not Admission
                    or type(sample.arrived) is not int or sample.arrived<sent))):
            self.stop("sample_clock")
            return (UNKNOWN,)*len(group)
        if sample is None or sample.arrived>=decision:
            return super().issue(at,group,proof)
        options = project(self.jobs,group,sample.totals)
        if (options is None or type(sample.jobs) is not tuple
                or sample.jobs!=self.jobs or not all(map(valid_job,sample.jobs))
                or type(sample.requests) is not frozenset
                or len(sample.requests)!=len(group)
                or not all(map(key,sample.requests))
                or any(not key(q.request) or q.request not in sample.requests for q in group)):
            self.stop("admission")
            return (UNKNOWN,)*len(group)
        self.admission = sample
        observed = tuple(
            q._replace(claim=opts[0],endpoint=opts[0])
            if len(opts)==1 and q.claim is not None and q.endpoint is not None else q
            for q,opts in zip(group,options,strict=True))
        return super().issue(at,observed,proof)

    def close(self, group):
        sample = getattr(self,'admission',None)
        self.admission = None
        if sample and type(group) is tuple and len(group)==len(self.pending):
            fixed = []
            for q,record in zip(self.pending,group,strict=True):
                if type(record) is not tuple or len(record)!=3:
                    return self.stop("receipt")
                if q.claim is None or q.endpoint is None:
                    q = q._replace(claim=record[2],endpoint=record[2])
                fixed.append(q)
            if project(self.jobs,tuple(fixed),sample.totals) is None:
                return self.stop("closure_counts")
        return super().close(group)
