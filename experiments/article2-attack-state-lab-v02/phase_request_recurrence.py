"""Passive request estimates with object recurrence in closed groups only.

One serialized observer per trusted namespace. A gap requires a fresh
observation period. The source establishes continuity across key changes.
The same object on a different service is a different observation.
"""
from types import MappingProxyType
from typing import NamedTuple

import phase_request_series as series
import phase_request_series_boundary as edge
from phase_request_history import ALL, Query, MIN_SUPPORT, decide


def lookup(table, detail, state, repeat):
    # Stay at the best supported depth, even if a shorter split is available.
    for key in state.inputs()[0]:
        base = table.get(key)
        if base:
            return detail.get((key,repeat),base)
    return ()


class Model:
    def __init__(self, base, detail, cutoff):
        if (type(base) is not edge.Model or type(cutoff) is not int or
                not 500000 <= cutoff <= 1000001):
            raise ValueError('bad model')
        for k,counts in detail.items():
            if (type(k) is not tuple or len(k)!=2 or not edge.valid_key(k[0],'joint')
                    or k[0] not in base.tables[0] or type(k[1]) is not bool
                    or type(counts) is not tuple or len(counts)!=6
                    or any(type(n) is not int or n<0 for n in counts)
                    or sum(counts)<MIN_SUPPORT):
                raise ValueError('invalid recurrence cell')
        for key, counts in base.tables[0].items():
            parts = [detail[key,v] for v in (False,True) if (key,v) in detail]
            for i,n in enumerate(counts):
                total = sum(v[i] for v in parts)
                if total>n or (len(parts)==2 and total!=n):
                    raise ValueError('split inconsistent with base')
        self.base = base.tables[0]
        self.detail = MappingProxyType(dict(detail))
        self.cutoff = cutoff

    def infer(self, state, repeat):
        counts = lookup(self.base,self.detail,state,repeat)
        mask = decide(counts,self.cutoff).phases
        return mask if state.state.diverse or mask==1 else ALL


class Choices(NamedTuple):
    services: dict
    other: dict

    def get(self, call, repeat):
        svc, obj = call.service,call.query.resource
        variants = self.services.get(svc,self.other)
        pair = variants.get(obj,variants[None])
        return pair[(call.query.method=='POST')*2+repeat]


def prepare(model, history):
    """Enumerate equality classes, never real future methods or objects."""
    s = history.state
    tail = s.tail[-1] if s.tail else None
    resources = tail.resources if tail else ()
    # Saturated counters have forgotten their members. Equality still
    # matters for the other counter, service change and first diversity.
    hosts = set(tail.hosts if tail else ())
    hosts.update(h for h,_ in resources)
    hosts.update(h for h in (s.first,history.last) if h is not None)
    other = max(hosts,default=-1)+1
    choices = {}
    for h in (*hosts,other):
        objects = {o for service,o in resources if h==service}
        fresh = max(objects,default=-1)+1
        table = {}
        for o in (*objects,fresh):
            values = []
            for method in ('GET','POST'):
                item = series.Intake(Query('placeholder','unused',o,method),h)
                step = history.append(item)
                values.extend(model.infer(step,r) for r in (False,True))
            table[None if o==fresh else o] = tuple(values)
        choices[h] = table
    fallback = choices.pop(other)
    return Choices(choices,fallback)


class Receiver(series.Observer):
    """Estimate one complete intake group, then consume its server links.

    The base observer validates the stream, including key retirement.
    A single history can be prepared. Ambiguous histories are evaluated
    on demand, retaining all alternatives without a state cross product.
    """
    def __init__(self, original, model, *, prepared=False):
        super().__init__(original)
        if type(model) is not Model or type(prepared) is not bool:
            raise ValueError('invalid receiver')
        self.fitted = model
        self.paths = {}
        self.objects = {}
        self.ready = {}
        self.empty = prepare(model,edge.History()) if prepared else None

    def _stop(self):
        self.paths.clear()
        self.objects.clear()
        self.ready.clear()
        return super()._stop()

    def begin(self, tick, calls, *, complete):
        values = super().begin(tick,calls,complete=complete)
        return values if self.valid else (ALL,)*len(values)

    def _estimate(self, item):
        key = item.query.before
        repeat = (item.service,item.query.resource) in self.objects.get(key,())
        fast = self.ready.get(key,self.empty)
        if fast is not None:
            return fast.get(item,repeat)
        result = 0
        for history in self.paths.get(key,edge.FRESH):
            result |= self.fitted.infer(history.append(item),repeat)
        return result

    def finish(self, links):
        pending = self.pending
        if not super().finish(links):
            return False
        items = {call.query.request:call for call in pending}
        groups,targets = {},set()
        for link in links:
            call = items[link.request]
            key = call.query.before
            groups.setdefault(key,[]).append((call,link))
            if link.after!=key:
                targets.add(link.after)
        for key in groups.keys()-targets:
            paths = self.paths.pop(key,edge.FRESH)
            objects = self.objects.pop(key,set())
            self.ready.pop(key,None)
            while key in groups:
                group = groups[key]
                step = series.advance(paths,tuple(group))
                if step is None:
                    return self._stop()
                objects.update((call.service,call.query.resource) for call,_ in group)
                after,paths = step
                if after==key:
                    break
                key = after
            self.paths[key],self.objects[key] = paths,objects
            if self.empty is not None:
                self.ready[key] = prepare(self.fitted,next(iter(paths))) if len(paths)==1 else None
        return True
