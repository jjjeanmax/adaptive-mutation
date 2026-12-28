"""An ordinary explanation based on an intersection of service recovery windows.

One instance per already validated pair of local tasks. This component can
only widen its input. It never designates a request as benign on its own.
"""
from typing import NamedTuple
from phase_request_arrival import Call, Result, Seen, GAP
from phase_request_handler_history import CATALOG, OPEN

MODES = ('base','opened','common','verified','possible')


class Episode(NamedTuple):
    service: int
    failed: int
    opened: int
    certain: bool
    last: int
    token: str
    receipt: int = -1


def overlap(a,b):
    low = max(a.failed,b.failed)
    upper = [t for t in (a.opened,b.opened) if t>=0]
    return bool(upper) and 0 <= low < min(upper)


def extend(prev,at,q,result,bit,verified):
    if (q.token!=result.token or result.joined or result.status is None or
            q.kind not in (OPEN,CATALOG)):
        return None
    if prev and (prev.service!=q.service or not 0<at-prev.last<=GAP):
        prev = None
    if q.method=='POST' and q.kind==OPEN:
        if prev and prev.opened>=0:
            prev = None
        if result.after==q.before and result.status==401 and bit is False:
            return Episode(q.service,at,-1,verified and (not prev or prev.certain),at,q.token)
        if result.after!=q.before and result.status==200 and bit is True:
            return Episode(q.service,prev.failed if prev else -1,at,
                           verified and (not prev or prev.certain),at,q.token)
    if (prev and prev.opened>=0 and q.method=='GET' and q.kind==CATALOG
            and result.status==200 and result.after==q.before and bit is None):
        return prev._replace(last=at,token=q.token,receipt=-1)
    return None


class CommonWindow:
    def __init__(self):
        self.lines = {}
        self.tick = -1
        self.pending = []
        self.current = None
        self.disabled = False

    def _commit(self):
        # If several operations touch the same task at the same tick, their
        # internal order is unavailable. Do not select any of their outcomes.
        touched = set()
        multiple = set()
        for call,result,_,_ in self.pending:
            keys = {call.before,result.after}
            multiple.update(keys & touched)
            touched.update(keys)
        for call,result,bit,verified in self.pending:
            prev = self.lines.pop(call.before,None)
            if call.before in multiple or result.after in multiple or result.after in self.lines:
                self.lines.pop(result.after,None)
                continue
            row = extend(prev,self.tick,call,result,bit,verified)
            if row:
                self.lines[result.after] = row
        self.pending.clear()
        if len(self.lines)>2:
            self.disabled = True
            self.lines.clear()

    def issue(self,base,at,call,receipts=(),*,changed=False):
        if (self.current is not None or type(at) is not int or at<0 or at<self.tick
                or type(base) is not int or not 1<=base<=63 or not isinstance(call,Call)
                or type(changed) is not bool):
            raise ValueError('invalid issue')
        unchanged = (base,)*len(MODES)
        if at>self.tick:
            self._commit()
            self.tick = at
        if changed:
            self.lines.clear()
            self.pending.clear()
        self.current = call
        for r in receipts:
            if not isinstance(r,Seen) or type(r.stamp) is not int or not 0<=r.stamp<at:
                raise ValueError('noncausal receipt')
            for key,ep in tuple(self.lines.items()):
                if ep.token!=r.token:
                    continue
                if key!=r.after or r.stamp<ep.last or ep.receipt>=0:
                    del self.lines[key]
                else:
                    self.lines[key] = ep._replace(receipt=r.stamp)
        if (self.disabled or base&1 or call.method!='GET' or call.kind!=CATALOG
                or len(self.lines)!=2 or call.before not in self.lines):
            return unchanged
        a = self.lines[call.before]
        b, = (v for k,v in self.lines.items() if k!=call.before)
        if a.opened<0 or any(ep.service!=call.service or ep.receipt<0
                             or not 0<at-ep.last<=GAP for ep in (a,b)):
            return unchanged
        both = b.opened>=0
        possible = overlap(a,b)
        return (base,base|int(both),base|int(both and possible),
                base|int(both and possible and a.certain and b.certain),base|int(possible))

    def close(self,result,bit,verified):
        if (not self.current or not isinstance(result,Result)
                or result.token!=self.current.token or type(verified) is not bool
                or (bit is not None and type(bit) is not bool)):
            raise ValueError('invalid closure')
        if not self.disabled:
            self.pending.append((self.current,result,bit,verified))
        self.current = None
