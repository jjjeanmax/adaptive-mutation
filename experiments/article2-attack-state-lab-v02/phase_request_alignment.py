"""Passive prefix alignment for a pinned, independently keyed routine recording.

One trusted serial task, no interleaving. The current result never enters
begin(). Missing completion *status* branches to possible successors only,
not to arbitrary future steps. A missing request breaks the alignment.
"""
from phase_request_template import valid, include
from phase_request_history import key, query_ok, ALL


class Alignment:
    def __init__(self, doc, task, version):
        self.live = valid(doc) and key(task) and key(version) and (task,version)==doc[:2]
        self.doc = doc
        self.states = frozenset({0})
        self.pending = None
        self.line = None
        self.seen = set()
        self.last = -1

    def stop(self):
        self.live = False
        self.states = frozenset()
        self.pending = None
        return False

    def begin(self, tick, q):
        if not (self.live and self.pending is None and type(tick) is int
                and self.doc.registered<tick<self.doc.expires and self.last<tick
                and query_ok(q) and self.line in (None,q.before) and q.request not in self.seen):
            return self.stop()
        matches = set()
        steps = self.doc.steps
        for i in self.states:
            if i>0 and q.method=='GET' and steps[i-1][:2]==(q.method,q.resource):
                matches.add((steps[i-1][2],i))
            if i<len(steps) and steps[i][:2]==(q.method,q.resource):
                j = i+1
                if q.method=='GET':
                    while j<len(steps) and steps[j]==steps[i]:
                        j += 1
                matches.add((steps[i][2],j))
        if not matches:
            return self.stop()
        self.last = tick
        self.seen.add(q.request)
        self.line = q.before
        self.pending = (q,frozenset(matches))
        return True

    def finish(self,q,status,*,observed):
        if not (self.live and self.pending and query_ok(q) and self.pending[0]==q
                and type(observed) is bool
                and ((observed and type(status) is int and 100<=status<=599)
                     or (not observed and status is None))):
            return self.stop()
        candidates = self.pending[1]
        self.pending = None
        self.states = frozenset(j for code,j in candidates if not observed or code==status)
        if not self.states:
            return self.stop()
        return True

    def adjust(self,q,mask):
        """For the pending registration only. No authorization is inferred."""
        if not (self.live and self.pending and query_ok(q) and self.pending[0]==q):
            return ALL
        return include(mask,True)
