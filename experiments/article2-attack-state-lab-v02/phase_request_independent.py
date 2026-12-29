"""Passive per-worker estimates for trusted, separate serial streams.

Split is a reference demultiplexer for an ordered archive with at most
two initial aliases. The live path uses one Worker per dedicated pipe.
Neither path looks at the current outcome until after returning its mask.
"""
from phase_request_arrival import Call, Seen
from phase_request_history import key
from phase_request_ingress import ALL, reconcile
from phase_request_task_start import _task, _origin


class Worker:
    """One local trusted assignment. A different task needs a fresh instance."""
    def __init__(self, task, model):
        if not _task(task):
            raise ValueError('bad assignment')
        self.task = task
        self.model = model
        self.alias = task.initial
        self.keys = {self.alias}
        self.next = 1
        self.last = task.assigned
        self.pending = None
        self.stopped = False

    def stop(self):
        self.stopped = True
        self.pending = None
        return ALL

    def issue(self, task, position, event, *, starts=(), subtype=None):
        if (self.stopped or self.pending is not None or not _task(task)
                or task != self.task or type(position) is not int or self.next != position
                or type(event) is not tuple or len(event) != 6
                or type(event[0]) is not int or event[0] < self.last
                or type(event[1]) is not Call or event[1].before != self.alias
                or not key(event[1].token) or not key(event[1].before)):
            return self.stop()
        at,q = event[:2]
        if position == 1:
            if not _origin(task,q.token,starts,at):
                return self.stop()
        elif type(starts) is not tuple or starts:
            return self.stop()
        self.pending = q
        self.last = at
        self.next += 1
        try:
            answer = self.model.issue(event,subtype=subtype)
            if (self.model.disabled or type(answer) is not int
                    or not 1 <= answer <= ALL):
                return self.stop()
            return answer
        except (ValueError,TypeError,OverflowError):
            return self.stop()

    def finish(self, token, *, authorizations=None, ordinary=None):
        q = self.pending
        if self.stopped or q is None or not key(token) or q.token != token:
            self.stop()
            return False
        self.pending = None
        try:
            if (not self.model.finish(token,authorizations=authorizations,ordinary=ordinary)
                    or self.model.disabled):
                self.stop()
                return False
            if authorizations is not None:
                proof = reconcile(q,authorizations)
                if proof is None:
                    self.stop()
                    return False
                after = proof[0].after
                if after != self.alias:
                    if after in self.keys:
                        self.stop()
                        return False
                    self.alias = after
                    self.keys.add(after)
        except (ValueError,TypeError,OverflowError):
            self.stop()
            return False
        return True


class Split:
    """Archive only. Preserve delivery and loss order before splitting."""
    def __init__(self, factory):
        self.factory = factory
        self.active = {}
        self.used = set()
        self.owner = {}
        self.mail = {}
        self.notices = {}
        self.pending = None
        self.failed = set()
        self.unknown = False
        self.last = -1
        self.stop_all = False
        self.incoming = self.taken = 0

    def stop(self):
        self.stop_all = True
        self.pending = None
        return ALL

    def issue(self, event, *, subtype=None):
        if self.stop_all or self.pending is not None or type(event) is not tuple or len(event)!=6:
            return self.stop()
        at,q,receipts,notice,change,batch = event
        if (type(at) is not int or at<self.last or type(q) is not Call
                or not key(q.token) or not key(q.before) or q.token in self.owner
                or type(receipts) is not tuple or type(batch) is not tuple
                or len(receipts)!=len(batch)):
            return self.stop()
        self.last = at
        if q.before not in self.active:
            if q.before in self.used or self.unknown or len(self.mail)>=2:
                return self.stop()
            lane = self.factory()
            self.active[q.before] = lane
            self.used.add(q.before)
            self.mail[lane] = []
        lane = self.active[q.before]
        if notice is not None:
            for model in self.mail:
                self.notices[model] = notice
        for ack,n in zip(receipts,batch):
            if (type(ack) is not Seen or not key(ack.token) or ack.token not in self.owner
                    or type(ack.stamp) is not int or not 0<=ack.stamp<at
                    or (ack.token,ack.after,ack.stamp) !=
                        (getattr(n,'token',None),getattr(n,'after',None),getattr(n,'received',None))):
                return self.stop()
            self.mail[self.owner[ack.token]].append((ack,n))
            self.incoming += 1
        self.owner[q.token] = lane
        self.pending = lane,q
        messages = self.mail[lane]
        self.taken += len(messages)
        self.mail[lane] = []
        own = (at,q,tuple(p[0] for p in messages),self.notices.pop(lane,None),
               change,tuple(p[1] for p in messages))
        if lane in self.failed:
            return ALL
        answer = lane.issue(own,subtype=subtype)
        if lane.disabled:
            self.failed.add(lane)
            self.unknown = True
            return ALL
        return answer

    def finish(self, token, *, authorizations=None, ordinary=None):
        if self.stop_all or self.pending is None:
            self.stop()
            return False
        lane,q = self.pending
        self.pending = None
        if not key(token) or token!=q.token:
            self.stop()
            return False
        if lane in self.failed:
            return False
        ok = lane.finish(token,authorizations=authorizations,ordinary=ordinary)
        if not ok or lane.disabled:
            self.unknown = True
            self.failed.add(lane)
            return False
        if authorizations is not None:
            proof = reconcile(q,authorizations)
            if proof is None:
                self.stop()
                return False
            after = proof[0].after
            if after != q.before:
                if after in self.used:
                    self.stop()
                    return False
                del self.active[q.before]
                self.active[after] = lane
                self.used.add(after)
        return True
