"""Study 329B. Passive isolation only for a trusted, serial two-line epoch.

Assume fresh, unique aliases from the service. Missing evidence does not
identify a successor. Only healthy lanes get messages or a phase history.
Unresolvable conflicts invalidate the whole epoch. No access decisions.
"""
from phase_request_arrival import Call, Result, Seen
from phase_request_handler_history import OPEN, UNKNOWN
from phase_request_history import key
from phase_request_independent import Split
from phase_request_ingress import ALL, reconcile
from phase_request_outcome_history import Note


class Isolated(Split):
    """Retain the original Split for healthy observations and all predictions.

    After a missing opening confirmation, only a currently registered alias
    and its confirmed rotations may continue. All other fresh names remain
    unbound for the entire epoch, even on a later receipt or valid grant.
    """

    def __init__(self, factory):
        super().__init__(factory)
        self.quarantine = set()
        self.claimed = set()
        self.closed = {}
        self.acknowledged = set()
        self.retired = set()
        self.unbound = None
        self.skipped = self.discarded = self.missing = 0

    def stop(self):
        self.unbound = None
        return super().stop()

    def _conflict(self):
        self.stop()
        return False

    def _reserve(self, name):
        if name in self.used and name not in self.quarantine:
            return False
        self.quarantine.add(name)
        self.used.add(name)
        return True

    def _route(self, at, receipts, batch):
        """Check exact prior tokens even when their lane is now unusable."""
        accepted, notes = [], []
        for ack,n in zip(receipts,batch):
            if (type(ack) is not Seen or type(n) is not Note or not key(ack.token)
                    or not key(ack.after) or not key(n.before) or not key(n.after)
                    or not key(n.token) or type(n.ok) is not bool
                    or type(ack.stamp) is not int or type(n.received) is not int
                    or type(n.returned) is not int or ack.token in self.acknowledged
                    or (ack.token,ack.after,ack.stamp)!=(n.token,n.after,n.received)):
                return None
            old = self.closed.get(ack.token)
            if old is None:
                return None
            stamp,before,after,ok = old
            if (before!=n.before or not stamp<=n.returned<=n.received<at or
                    (after is not None and after!=n.after) or (ok is not None and ok!=n.ok)):
                return None
            self.acknowledged.add(n.token)
            if after is None:
                # A late receipt is never an authorization. Reject a claim
                # on any registered live or retired key. A previously unseen
                # name can only be reserved against subsequent assignment.
                if n.after!=before:
                    if n.after in self.claimed or n.after in self.retired or not self._reserve(n.after):
                        return None
                    self.claimed.add(n.after)
                self.discarded += 1
            elif n.token not in self.owner or self.owner[n.token] in self.failed:
                self.discarded += 1
            else:
                accepted.append(ack)
                notes.append(n)
        return tuple(accepted),tuple(notes)

    def issue(self, event, *, subtype=None):
        if (self.stop_all or self.pending is not None or self.unbound is not None
                or type(event) is not tuple or len(event)!=6):
            return self.stop()
        at,q,receipts,notice,change,batch = event
        if (type(at) is not int or at<0 or at<self.last or type(q) is not Call
                or not key(q.token) or not key(q.before) or q.token in self.closed
                or q.before in self.retired or type(receipts) is not tuple
                or type(batch) is not tuple or len(receipts)!=len(batch)):
            return self.stop()
        routed = self._route(at,receipts,batch)
        if routed is None:
            return self.stop()
        seen,notes = routed
        if q.before in self.quarantine or (self.unknown and q.before not in self.active):
            if not self._reserve(q.before):
                return self.stop()
            self.last = at
            if notice is not None:
                for lane in self.active.values():
                    self.notices[lane] = notice
            for ack,n in zip(seen,notes):
                self.mail[self.owner[ack.token]].append((ack,n))
                self.incoming += 1
            self.unbound = q
            self.skipped += 1
            return ALL
        answer = super().issue((at,q,seen,notice,change,notes),subtype=subtype)
        if self.pending and self.pending[0] in self.failed:
            return self.stop()
        return answer

    def finish(self, token, *, authorizations=None, ordinary=None):
        if self.stop_all or (self.unbound is None and self.pending is None):
            return self._conflict()
        unbound = self.unbound is not None
        q = self.unbound if unbound else self.pending[1]
        if (not key(token) or token!=q.token or
                (authorizations is None)==(ordinary is None)):
            return self._conflict()
        ok = None
        if authorizations is not None:
            if type(authorizations) is not tuple:
                return self._conflict()
            if authorizations:
                proof = reconcile(q,authorizations)
                if proof is None:
                    return self._conflict()
                after = proof[0].after
                ok = proof[1]
            elif q.method=='POST' and q.kind in (OPEN,UNKNOWN):
                after = None
            else:
                return self._conflict()
        else:
            if (type(ordinary) is not tuple or len(ordinary)!=3 or q.kind==OPEN
                    or type(ordinary[0]) is not Result or ordinary[0].token!=token
                    or ordinary[0].after!=q.before or ordinary[1] is not None):
                return self._conflict()
            after = q.before
            if type(ordinary[0].status) is int:
                ok = 200<=ordinary[0].status<300
        if after is not None and after!=q.before:
            if after in self.used:
                return self._conflict()
            self.retired.add(q.before)
            self.claimed.add(after)
        self.closed[token] = self.last,q.before,after,ok
        if unbound:
            self.unbound = None
            if after is not None and not self._reserve(after):
                return self._conflict()
            return False
        if after is None:
            # Drop this instance and its queue. No pending result or receipt
            # from a damaged line is allowed to enter the other model.
            lane, _ = self.pending
            self.pending = None
            self.unknown = True
            self.missing += 1
            self.failed.add(lane)
            del self.active[q.before]
            self.quarantine.add(q.before)
            self.notices.pop(lane,None)
            self.discarded += len(self.mail[lane])
            self.incoming -= len(self.mail[lane])
            self.mail[lane].clear()
            return False
        if not super().finish(token,authorizations=authorizations,ordinary=ordinary):
            return self._conflict()
        return True
