"""Passive, task-scoped projection with post-publication resource recovery.

Use one instance per session/task/version. No phase label, intent, or
outcome enters begin(). Only linked service observations may fill a gap
at finish(). The caller authenticates the observation source and times.
"""
from collections import Counter

from phase_request_conflict import ConflictHistory
from phase_request_frontier import Observer, decide
from phase_request_history import ALL, Query, query_ok, key
from phase_request_recovery import Missing
from phase_request_resilient import Hint, recent
from phase_request_series import Intake, Link


def identity(field):
    if type(field) is Intake:
        if query_ok(field.query) and type(field.service) is int and field.service >= 0:
            return field.query[:2]
    elif type(field) in (Hint, Missing) and key(field.request) and key(field.before):
        if type(field) is Missing or (type(field.method) is str and field.method in ('GET','POST')
                and type(field.service) is int and field.service >= 0
                and (field.repeated is None or type(field.repeated) is bool)):
            return field[:2]
    raise ValueError('invalid intake')


class Stream:
    def __init__(self, *models):
        self.observer = Observer(*models)
        self.guard = ConflictHistory()
        self.pending = self.batch = None
        self.recovered = {}
        self.valid = True

    @property
    def windows(self):
        return self.observer.model.windows

    def stop(self):
        self.valid = False
        self.observer.model._stop()
        self.observer.tables.clear()
        self.guard.stop()
        self.recovered.clear()
        self.pending = self.batch = None
        return False

    def project(self, tick, field, name):
        table = self.observer.tables.get(name)
        if type(field) is Intake:
            q = field.query
            return decide(table, tick, q.method, field.service, q.resource)
        if type(field) is Hint:
            return decide(table, tick, field.method, field.service, repeated=field.repeated)
        return ALL

    def begin(self, tick, calls, *, complete):
        m = self.observer.model
        try:
            if (not self.valid or not m.valid or self.pending is not None
                    or complete is not True or type(tick) is not int or tick <= m.last
                    or type(calls) is not tuple or not 1 <= len(calls) <= 4096
                    or len(calls) + len(m.seen) > 65536):
                raise ValueError('incomplete or noncausal group')
            names = tuple(map(identity,calls))
            counts = Counter(k for _,k in names)
            if (max(counts.values()) > 2 or not m.closed.isdisjoint(counts)
                    or any(r in m.seen for r,_ in names)):
                raise ValueError('invalid lineage')
            masks = bytes(self.project(tick,x,k) for x,(_,k) in zip(calls,names,strict=True))
            votes = self.guard.begin(names,masks)
            self.batch = tick,calls
            # The task coordinator uses only the request field to join closure links.
            self.pending = tuple(x if type(x) is Intake else Intake(Query(r,k,0,'GET'),0)
                                 for x,(r,k) in zip(calls,names,strict=True))
            return tuple((v.raw,v.supported,v.explicit) for v in votes)
        except (ValueError,TypeError):
            self.stop()
            return ((ALL,)*3,)*(len(calls) if type(calls) is tuple else 1)

    def finish(self, links):
        if not self.valid or self.batch is None or type(links) is not tuple:
            return self.stop()
        tick,calls = self.batch
        fields = []
        for field in calls:
            r,k = identity(field)
            item = self.recovered.pop(r,None)
            if item is not None:
                if type(item) is not Intake or type(field) is not Hint:
                    return self.stop()
                try:
                    if identity(item) != (r,k):
                        return self.stop()
                except ValueError:
                    return self.stop()
                if (field.method != item.query.method or field.service != item.service
                        or field.repeated is not None and field.repeated !=
                        (item.query.resource in recent(self.windows.get(k,()),field.service))):
                    return self.stop()
                field = item
            fields.append(field)
        if self.recovered or any(type(link) is not Link for link in links):
            return self.stop()
        self.batch = self.pending = None
        # The returned answers for reconstructed calls must never leave this method.
        self.observer.begin(tick,tuple(fields),complete=True)
        if not self.observer.model.valid or not self.observer.finish(links):
            return self.stop()
        return self.guard.close(links,verified=True) or self.stop()
