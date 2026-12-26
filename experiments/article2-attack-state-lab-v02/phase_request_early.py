"""Co-located passive forecast. Prepare only after trusted closure.

Use a single serialized owner. At intake validate the entire group and
check membership in the causal stream before releasing any result.
Compare against the full receiver before committing links.
"""
from phase_request_frontier import Observer, ALL
from phase_request_local import admit, _HEX
from phase_request_recovery import Missing
from phase_request_resilient import Hint
from phase_request_series import Intake, Link


def lookup(table,tick,field):
    if table is None or type(tick) is not int or not table.after<tick<2**64:
        return ALL
    method = type(field) is Hint
    if method:
        verb,service = field.method,field.service
        # A claimed repeat can describe an empty class. It is safe to
        # short-circuit only when that class is known to be nonempty.
        if type(field.repeated) is not bool:
            return ALL
        if field.repeated:
            partial,_ = table.hosts.get(service,table.hosts[None])
            rule = partial[verb=='POST'][2]
            return rule.aged if any(lo<=tick<=hi for lo,hi in rule.spans) else rule.fresh
    else:
        verb,service = field.query.method,field.service
    m = verb=='POST'
    rule = table.by_method[m]
    if rule.fresh==ALL:
        partial,row = table.hosts.get(service,table.hosts[None])
        rule = partial[m][0]
        if rule.fresh==ALL:
            if method:
                rule = partial[m][1+field.repeated]
            else:
                rule = row.get(field.query.resource,row[None])[m]
    if rule.fresh!=ALL and rule.spans:
        # Age can widen an otherwise unanimous answer. A more specific
        # input can still be decisive, so fall back to the exact full rule.
        for lo,hi in rule.spans:
            if lo<=tick<=hi:
                partial,row = table.hosts.get(service,table.hosts[None])
                if method:
                    specific = partial[m][1+field.repeated]
                else:
                    specific = row.get(field.query.resource,row[None])[m]
                for start,end in specific.spans:
                    if start<=tick<=end:
                        return specific.aged
                return specific.fresh
    return rule.fresh


class Stream:
    def __init__(self,*args):
        self.obs = Observer(*args)
        self.recent = {}
        self.pending = None
        self.valid = True

    def _stop(self):
        self.pending = None
        self.valid = False
        self.recent.clear()
        self.obs.tables.clear()
        self.obs.model._stop()
        return False

    def issue(self,tick,wire,observed,*,complete):
        """The caller supplies immutable pre-loss objects to the sensor only."""
        try:
            return self._issue(tick,wire,observed,complete)
        except (ValueError,TypeError,AttributeError,OverflowError):
            self._stop()
            return bytes([ALL])*(len(wire) if type(wire) is tuple and 1<=len(wire)<=4096 else 1)

    def _issue(self,tick,wire,observed,complete):
        history = self.obs.model
        if (not self.valid or not history.valid or self.pending is not None
                or complete is not True or type(tick) is not int or not history.last<tick<2**64
                or type(wire) is not tuple or type(observed) is not tuple
                or not 1<=len(wire)<=4096 or len(observed)!=len(wire)
                or len(wire)+len(history.seen)>65536):
            raise ValueError('invalid epoch or size')
        admit(wire)
        inputs = []
        counts, unique = {}, set()
        fallback = False
        for field,item in zip(wire,observed,strict=True):
            if type(field) is Missing:
                if type(item) is not Intake:
                    raise ValueError('invalid sensor input')
                admit((item,))
                req,name = field.request,field.before
                if req!=item.query.request or name!=item.query.before:
                    raise ValueError('crossed sensor input')
                repeated = (item.service,item.query.resource) in self.recent.get(name,())
                field = Hint(req,name,item.query.method,item.service,repeated)
            else:
                if item is not field:
                    raise ValueError('unbound visible input')
                req,name = field.query.request,field.query.before
            if (name in history.closed or req in unique or req in history.seen
                    or counts.get(name,0)>=2):
                raise ValueError('invalid lineage or request')
            counts[name] = counts.get(name,0)+1
            unique.add(req)
            if name in history.objects and name not in self.obs.tables:
                fallback = True
            inputs.append((name,field))
        fields = tuple(field for _,field in inputs)
        if fallback:
            payload = bytes(v[4] for v in self.obs.begin(tick,fields,complete=True))
        else:
            tables = self.obs.tables
            payload = bytes(lookup(tables[name],tick,f) if name in tables else ALL
                            for name,f in inputs)
        self.pending = tick,fields,payload,fallback
        return payload

    def finish(self,links):
        if (not self.valid or self.pending is None or type(links) is not tuple
                or any(type(link) is not Link or type(link.after) is not str
                       or not _HEX(link.after) for link in links)):
            return self._stop()
        tick,fields,payload,fallback = self.pending
        self.pending = None
        if not fallback:
            checked = self.obs.begin(tick,fields,complete=True)
            if bytes(v[4] for v in checked)!=payload:
                return self._stop()
        before = {item.query.before for item in self.obs.model.pending or ()}
        if not self.obs.finish(links):
            return self._stop()
        for name in before:
            self.recent.pop(name,None)
        for link in links:
            name = link.after
            if name in self.obs.model.windows:
                self.recent[name] = frozenset((item.service,item.query.resource)
                    for w in self.obs.model.windows[name] for item in w.last)
        return True


class NativeStream(Stream):
    """The native lookup cannot use links. Reconstruct the validated history
    input only after receipt. The replay check runs before accepting closure.
    """

    def __init__(self,*args):
        import _phase_frontier
        super().__init__(*args)
        self.native = _phase_frontier

    def _issue(self,tick,wire,observed,complete):
        history = self.obs.model
        if not self.valid or not history.valid or self.pending is not None:
            raise ValueError('invalid state')
        payload = self.native.issue(wire,observed,tick,history.last,self.obs.tables,
                                    self.recent,history.seen,history.closed,history.objects,complete)
        if payload is None:
            return super()._issue(tick,wire,observed,complete)
        self.pending = tick,wire,payload,False,observed
        return payload

    def finish(self,links):
        if self.pending is not None and len(self.pending)==5:
            tick,wire,payload,_,observed = self.pending
            fields = []
            for item,field in zip(observed,wire,strict=True):
                if type(field) is Missing:
                    q = item.query
                    repeated = (item.service,q.resource) in self.recent.get(q.before,())
                    field = Hint(q.request,q.before,q.method,item.service,repeated)
                fields.append(field)
            self.pending = tick,tuple(fields),payload,False
        return super().finish(links)
