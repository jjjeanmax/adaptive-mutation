"""Exact shortcut for a single history and a uniquely assigned batch.

An observer belongs to one fixed pair of task revisions. Singleton states
can be stored as a tuple, avoiding repeated hashing of the full histories.
The general path retains all original rules and all possible alternatives.
"""
from phase_request_queue_counts import QueueCounts, Admission
from phase_request_task_counts import Prefix, rows, append
from phase_request_task_sources import Observation
from phase_request_task_intake import key, valid_job, operation, status_ok


class UniqueQueue(QueueCounts):
    fast_lanes = None
    fast_groups = 0

    def stop(self,reason):
        if type(self.states) is tuple:
            self.states = set()
        return super().stop(reason)

    def _index(self,job):
        # The exact validated objects are common in the local adapter.
        if job is self.jobs[0]:
            return 0
        if job is self.jobs[1]:
            return 1
        if valid_job(job):
            if job==self.jobs[0]:
                return 0
            if job==self.jobs[1]:
                return 1
        return -1

    def _unique(self, at, group, proof, sample, sent, decision):
        if (self.reason or self.pending or len(self.states)!=1
                or type(at) is not int or at<=self.tick
                or type(group) is not tuple or not 1<=len(group)<=4096
                or type(sent) is not int or type(decision) is not int
                or type(sample) is not Admission or type(sample.arrived) is not int
                or not 0<=sent<=sample.arrived<decision or sample.jobs is not self.jobs
                or type(sample.requests) is not frozenset or len(sample.requests)!=len(group)
                or type(sample.totals) is not tuple or len(sample.totals)!=2):
            return None
        a,b = sample.totals
        if type(a) is not int or type(b) is not int or a<0 or b<0 or a+b!=len(group):
            return None
        state = next(iter(self.states))
        if proof is not None:
            if (type(proof) is not Prefix or proof.jobs is not self.jobs
                    or type(proof.through) is not int or proof.through!=self.tick
                    or type(proof.arrived) is not int or not self.tick<=proof.arrived<at
                    or type(proof.totals) is not tuple or len(proof.totals)!=2
                    or type(proof.totals[0]) is not int or type(proof.totals[1]) is not int
                    or proof.totals!=(state[0].revision,state[1].revision)
                    or sum(proof.totals)!=len(self.seen)):
                return None
        names = set()
        indices = []
        for q in group:
            if (type(q) is not Observation or not key(q.request)
                    or q.request in self.seen or not operation(q.method,q.service,q.kind)):
                return None
            names.add(q.request)
            x,y = self._index(q.claim),self._index(q.endpoint)
            if x<0 or y<0:
                return None
            if x==y:
                a -= x==0
                b -= x==1
                indices.append(x)
            else:
                indices.append(None)
        if names!=sample.requests or not all(map(key,sample.requests)) or min(a,b)!=0:
            return None
        if a or b:
            spare = int(bool(b))
            indices = [spare if x is None else x for x in indices]
        return state,indices,names

    def issue_at(self, at, group, proof, sample, *, sent, decision):
        result = self._unique(at,group,proof,sample,sent,decision)
        if result is None:
            self.fast_lanes = None
            return super().issue_at(at,group,proof,sample,sent=sent,decision=decision)
        state,self.fast_lanes,names = result
        self.fast_groups += 1
        self.admission = sample
        self.seen.update(names)
        self.tick,self.pending = at,group
        out = []
        for q,i in zip(group,self.fast_lanes,strict=True):
            h = state[i]
            view = None if h.updated<0<=state[1-i].updated else rows(h,at)
            out.append(self.model.infer(view,q.method,q.service,q.kind))
        return tuple(out)

    def close(self, group):
        if self.fast_lanes is None:
            return super().close(group)
        lanes,self.fast_lanes = self.fast_lanes,None
        self.admission = None
        if self.reason or type(group) is not tuple or len(group)!=len(self.pending):
            return self.stop("closure")
        state = next(iter(self.states))
        for q,i,r in zip(self.pending,lanes,group,strict=True):
            if (type(r) is not tuple or len(r)!=3 or not key(r[0]) or q.request!=r[0]
                    or (r[1] is not None and not status_ok(r[1]))):
                return self.stop("receipt")
            if r[2] is not None:
                return self.stop("unexpected_resolution")
            state = append(state,i,self.tick,q,r[1])
        self.states = (state,)
        self.pending = ()
        return True
