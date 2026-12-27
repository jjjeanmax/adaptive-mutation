"""Passive projection of a complete batch on disjoint prior observer keys.

This is not a split into independent tasks. Only the read-only lookups are
factored. The single authoritative close still sees every rotation, every
shared successor, and the original unordered group at the original time.
"""
from collections import Counter

from phase_request_prepared_hint import HintStream
from phase_request_streaming import Choice, Estimate, Hint, Intake, PhaseStream, identity


class DistinctStream(HintStream):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self._batch = self._issued_batch = None
        self.prepared_batches = 0

    def _stop(self):
        self._batch = self._issued_batch = None
        return super()._stop()

    def _independent(self,tick,observed,fields,complete):
        if (type(fields) is not tuple or not 2<=len(fields)<=4096
                or self._pending is not None
                or len(fields)+len(self._order._order.seen)>65536):
            return False
        requests,lines = set(),set()
        for f in fields:
            if type(f) is Intake:
                if not self._eligible(tick,observed,(f,),complete):
                    return False
            elif type(f) is Hint:
                if not self._projectable(tick,observed,f,complete):
                    return False
            else:
                return False
            rid,key = identity(f)
            if rid in requests or key in lines:
                return False
            requests.add(rid)
            lines.add(key)
        return True

    def receipt(self,record,*,verified):
        if self._batch is not None:
            # Validate the identifier before hashing it. Malformed receipts
            # must leave all pending histories intact.
            request = getattr(record,'request',None)
            if type(request) is not str or request in self._batch[-1]:
                return False
        return super().receipt(record,verified=verified)

    def begin(self,tick,observed,fields,*,complete):
        if self._batch is not None:
            self._stop()
        if not self._independent(tick,observed,fields,complete):
            return super().begin(tick,observed,fields,complete=complete)
        # Reuse the two proven single-call projections. Neither advances the
        # observation owner, writes status, or ingests a result during begin.
        pending,choices = [],[]
        for field in fields:
            choice, = super().begin(tick,observed,(field,),complete=True)
            if self._pending is None or not self.valid:
                self._stop()
                self._size = len(fields)
                return (Choice(),)*self._size
            choices.append(choice)
            pending.append(self._pending)
            self._pending = None
        self._size = len(fields)
        choices = tuple(choices)
        prior = frozenset(row[-1] for row in pending if row[-1] is not None)
        self._batch = tick,observed,fields,choices,pending,prior
        return choices

    def issue(self,cutoff,replies,*,trusted):
        if self._batch is None:
            return super().issue(cutoff,replies,trusted=trusted)
        tick,_,_,choices,pending,_ = self._batch
        if type(cutoff) is not int or cutoff<=tick or self._issued_batch is not None:
            self._stop()
            return (Estimate(),)*self._size
        expected = {c.question.hint.request for c in choices if c.question}
        safe = trusted is True and type(replies) is dict and replies.keys()<=expected
        out,admitted = [],{}
        for row,choice in zip(pending,choices,strict=True):
            self._pending = row
            q = choice.question
            part = {}
            if safe and q is not None and q.hint.request in replies:
                part[q.hint.request] = replies[q.hint.request]
            entry, = super().issue(cutoff,part,trusted=safe)
            if not self.valid or self._result is None:
                self._stop()
                return (Estimate(),)*self._size
            if q is not None and self._result[2] is not None:
                admitted[q.hint.request] = self._result[2]
            out.append(entry)
            self._pending = self._result = None
        self._issued_batch = cutoff,tuple(out),admitted
        self.prepared_batches += 1
        return self._issued_batch[1]

    def close(self,links,at,codes,*,verified):
        if self._batch is not None:
            if self._issued_batch is None:
                return self._stop()
            tick,observed,fields,choices,_,_ = self._batch
            cutoff,out,replies = self._issued_batch
            self._batch = self._issued_batch = None
            public = self.counts
            self.counts = Counter()
            try:
                original = PhaseStream.begin(self,tick,observed,fields,complete=True)
            finally:
                self.counts = public
            if original!=choices or PhaseStream.issue(self,cutoff,replies,trusted=True)!=out:
                return self._stop()
        return super().close(links,at,codes,verified=verified)
