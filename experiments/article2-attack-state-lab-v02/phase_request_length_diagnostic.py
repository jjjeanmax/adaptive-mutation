"""Optional diagnostic for prior response records. No current response or action.

A service-specific length table is not an independent witness. In particular,
a valid response with the same length can have another status. Never use this
module as a standalone source of authority.
"""
from types import MappingProxyType
from phase_request_streaming import PhaseStream, Hint, LIMIT, identity
from phase_request_status_pair import _valid


def resolve(service, receipt, cutoff, method, size, table, *, veto):
    if (not _valid(service) or not _valid(receipt) or type(cutoff) is not int
            or max(service.arrived,receipt.arrived)>=cutoff or service[:4]!=receipt[:4]
            or type(method) is not str or method not in ('GET','POST')
            or type(veto) is not bool):
        return None
    candidate = table.get((method,size)) if type(size) is int and size>=0 else None
    if type(candidate) is not int or not 100<=candidate<=599:
        candidate = None
    if service.code==receipt.code:
        return None if veto and candidate not in (None,service.code) else service.code
    return candidate if candidate in (service.code,receipt.code) else None


class LengthDiagnostic(PhaseStream):
    """Same ordered stream and trusted service close, including optional lengths."""
    def __init__(self,*args,table,veto):
        super().__init__(*args)
        if type(veto) is not bool:
            raise ValueError('bad mode')
        self._lengths = {}
        self._table = MappingProxyType(dict(table))
        self._veto = veto

    def close(self,links,at,codes,*,verified,lengths=None):
        if not super().close(links,at,codes,verified=verified):
            return False
        if type(lengths) is dict and lengths.keys()<=codes.keys():
            self._lengths.update(lengths)
        return True

    def _advance(self,name,tick,observed):
        item = self._waiting.pop(name,None)
        if item is None:
            return
        when,entries = item
        rows = []
        for field,event in entries:
            rid,_ = identity(field)
            other = self._inbox.pop(rid)
            length = self._lengths.pop(rid,None)
            method = field.method if type(field) is Hint else field.query.method
            code = resolve(event,other,observed,method,length,self._table,veto=self._veto)
            self.counts['n'] += 1
            self.counts['retained'] += int(code is not None)
            self.counts['selected'] += int(code is not None and event.code!=other.code)
            rows.append((field,method,code))
        if tick-when>LIMIT:
            self._past.pop(name,None)
        else:
            self._past[name].append(rows)
