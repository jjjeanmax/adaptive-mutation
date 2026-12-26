"""Earliest sufficient request fields for the passive last-group observer.

Compile after trusted closure. No current identity, resource or timestamp
enters the compilation. A partial lookup certifies a singleton only under
agreement for every possible *visible* request extending the prefix.
"""
from typing import NamedTuple
from phase_request_history import ALL, key
from phase_request_resilient import recent
from phase_request_visible_ready import MAX_PAIRS, MAX_CELLS


class Rule(NamedTuple):
    fresh: int
    aged: int
    spans: tuple


UNKNOWN = Rule(ALL, ALL, ())


class Frontier(NamedTuple):
    after: int
    any_request: Rule
    by_method: tuple
    hosts: dict


def agree(rules):
    """Intervals only widen a singleton, so disagreement cannot disappear."""
    bit, spans = 0, set()
    for rule in rules:
        if rule.fresh.bit_count()!=1 or (bit and bit!=rule.fresh):
            return UNKNOWN
        bit = rule.fresh
        if rule.aged != bit:
            spans.update(rule.spans)
    return Rule(bit, ALL, tuple(sorted(spans))) if bit else UNKNOWN


def _rule(primary, other, method):
    _, fresh, old, spans = primary[method]
    if fresh.chosen!=ALL:
        return Rule(fresh.chosen,old.chosen,spans)
    if other is None or not other[method]:
        return UNKNOWN
    bit,limits,_ = other[method]
    return Rule(bit, ALL, limits)


def compile_key(obs,name):
    """The visible and leave-one-out tables may partition objects differently."""
    if not obs.valid or obs.pending is not None or not key(name) or name in obs.closed:
        return None
    base = obs.ready.get(name)
    if base is None:
        return None
    extra = obs.checks.get(name)
    if extra is None:
        # A None table can mean a direct fallback. Do not elide that work.
        if obs.hidden.get(name) and len(obs.closed_groups.get(name,())) >= 2:
            return None
        extra = {}
    objects = obs.objects[name]
    if len(objects)>MAX_PAIRS or len(base)+len(extra)>2*MAX_CELLS:
        return None
    known = {}
    for h,o in objects:
        known.setdefault(h,set()).add(o)
    hosts = {}
    keys = known.keys() | base.keys() | extra.keys()
    for h in keys:
        visible = base.get(h,base[None])
        backup = extra.get(h,extra.get(None))
        seen = known.get(h,set())
        repeat = recent(obs.windows[name],h)
        if not repeat.issubset(seen):
            return None
        # Every previously visible pair plus a fresh object. Hidden objects
        # have no observable equality except membership in a visible class.
        labels = seen | {None}
        row = {}
        for o in labels:
            pair = visible.get(o,visible.get(-1,visible[None]))
            other = None if backup is None else backup.get(o,backup.get(-1,backup[None]))
            row[o] = tuple(_rule(pair,other,m) for m in (0,1))
        projected = tuple(tuple(agree(v[m] for o,v in row.items()
                                      if flag is None or (o in repeat)==flag)
                                for flag in (None,False,True)) for m in (0,1))
        hosts[h] = (projected,row)
    methods = tuple(agree(p[m][0] for p,_ in hosts.values()) for m in (0,1))
    return Frontier(obs.last,agree(methods),methods,hosts)


def decide(table,tick,method=None,service=None,obj=None,repeated=None):
    """Return all phases on a missing certificate or an inconsistent prefix."""
    if (type(table) is not Frontier or type(tick) is not int or tick<=table.after
            or method is not None and (type(method) is not str or method not in ('GET','POST'))
            or service is not None and (type(service) is not int or service<0)
            or obj is not None and (type(obj) is not int or obj<0)
            or repeated is not None and type(repeated) is not bool
            or method is None and service is not None
            or (obj is not None or repeated is not None) and service is None
            or (obj is not None and repeated is not None)):
        return ALL
    m = method=='POST'
    if method is None:
        rule = table.any_request
    elif service is None:
        rule = table.by_method[m]
    else:
        partial,row = table.hosts.get(service,table.hosts[None])
        if obj is None:
            rule = partial[m][0 if repeated is None else 1+repeated]
        else:
            rule = row.get(obj,row[None])[m]
    for lo,hi in rule.spans:
        if lo<=tick<=hi:
            return rule.aged
    return rule.fresh


class Observer:
    """One serialized observer. Preparations never cross an invalid closure."""

    def __init__(self,*args):
        from phase_request_omission_ready import Observer as Prepared
        self.model = Prepared(*args)
        self.tables = {}

    def begin(self,tick,calls,*,complete):
        from phase_request_series import Intake
        from phase_request_resilient import Hint
        from phase_request_recovery import Missing
        values = self.model.begin(tick,calls,complete=complete)
        if not self.model.valid:
            self.tables.clear()
            return ((ALL,)*5,)*len(values)
        result = []
        for field, (_,last,_) in zip(calls,values,strict=True):
            if type(field) is Missing:
                # The loss may hide registration and both attributes.
                result.append((last,ALL,ALL,ALL,ALL))
                continue
            if type(field) is Intake:
                _,name,obj,method = field.query
                repeated = None
            elif type(field) is Hint:
                name,method = field.before,field.method
                obj,repeated = None,field.repeated
            else:
                raise ValueError('unexpected validated observation')
            table = self.tables.get(name)
            early = decide(table,tick)
            verb = decide(table,tick,method)
            pair = decide(table,tick,method,field.service)
            detail = decide(table,tick,method,field.service,obj,repeated)
            if table is not None and type(field) is Intake and detail != last:
                raise RuntimeError('visible projection does not reproduce the model')
            if type(field) is Intake:
                detail = last
            if any(x!=ALL and x!=y for x,y in ((early,verb),(verb,pair),(pair,detail))):
                raise RuntimeError('inconsistent observation refinement')
            result.append((last,early,verb,pair,detail))
        return tuple(result)

    def finish(self,links):
        pending = self.model.pending
        if not self.model.finish(links):
            self.tables.clear()
            return False
        for item in pending:
            self.tables.pop(item.query.before,None)
        for name in {link.after for link in links}:
            table = compile_key(self.model,name)
            if table is not None:
                self.tables[name] = table
        return True
