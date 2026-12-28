"""Passive per-task intervals of readiness with a conservative set-valued output."""
from typing import NamedTuple
from phase_request_common_window import OPEN, CATALOG, GAP, Episode, extend
from phase_request_recovery_consistency import ConsistentWindow

MODES = ('base','order','any_open','independent','verified','resumed')


class Window(NamedTuple):
    last_failure: int = -1
    first_success: int = -1
    verified: bool = True
    broken: bool = False

    def observed(self, at, ok, verified):
        if type(at) is not int or at<0 or type(ok) is not bool or type(verified) is not bool:
            raise ValueError('bad readiness record')
        low = self.last_failure if ok else max(self.last_failure,at)
        high = self.first_success
        if ok and (high<0 or high>at):
            high = at
        return Window(low,high,self.verified and (ok or verified),self.broken or 0<=high<=low)


def needed(left,right):
    if any(w.broken or w.first_success<0 for w in (left,right)):
        return 0
    return 1 if max(left.last_failure,right.last_failure)<min(
        left.first_success,right.first_success) else 2


class IndependentWindows(ConsistentWindow):
    """Update only at a change of tick. Keys are already authenticated by the adapter."""

    def __init__(self):
        super().__init__()
        self.windows = {}
        self.resumed = {}
        self.unsafe = False
        self.required = 0

    def _commit(self):
        touched = set()
        for q,r,_,_ in self.pending:
            keys = {q.before,r.after}
            if keys & touched:
                self.unsafe = True
            touched.update(keys)
        for q,r,bit,verified in self.pending:
            known = self.windows.pop(q.before,{})
            old = self.resumed.pop(q.before,None)
            if r.after in self.windows:
                self.unsafe = True
            w = known.get(q.service,Window())
            if q.kind==OPEN and q.method=='POST' and not r.joined:
                if bit is False and r.status==401 and q.before==r.after:
                    w = w.observed(self.tick,False,verified)
                elif bit is True and r.status==200 and q.before!=r.after:
                    w = w.observed(self.tick,True,verified)
                else:
                    w = w._replace(broken=True)
                known[q.service] = w
            if len(known)>64:
                self.unsafe = True
                known.clear()
            self.windows[r.after] = known
            cur = extend(old,self.tick,q,r,bit,verified)
            # A completed read under the unchanged binding can re-establish
            # continuity only at the next request, with a matching receipt.
            if (not cur and old and old.opened>=0 and old.service==q.service
                    and old.receipt>=0 and self.tick-old.last>GAP
                    and q.method=='GET' and q.kind==CATALOG and q.before==r.after
                    and not r.joined and r.status==200 and bit is None):
                cur = old._replace(last=self.tick,token=q.token,receipt=-1)
            if cur:
                self.resumed[r.after] = cur
        if len(self.windows)>2:
            self.unsafe = True
            self.windows.clear()
            self.resumed.clear()
        super()._commit()

    def eligible(self,lines,at,call):
        if len(lines)!=2 or call.before not in lines:
            return 0,False
        windows = []
        for key,row in lines.items():
            w = self.windows.get(key,{}).get(call.service)
            if (w is None or row.opened<0 or row.service!=call.service or
                    not 0<at-row.last<=GAP or not row.last<=row.receipt<at):
                return 0,False
            windows.append(w)
        return needed(*windows),all(w.verified for w in windows)

    def issue(self,base,at,call,receipts=(),*,changed=False):
        receipts = tuple(receipts)
        prior = super().issue(base,at,call,receipts,changed=changed)[2]
        self.required = 0
        if changed:
            self.windows.clear()
            self.resumed.clear()
            self.unsafe = False
        for r in receipts:
            for key,ep in tuple(self.resumed.items()):
                if ep.token==r.token:
                    if key!=r.after or r.stamp<ep.last or ep.receipt>=0:
                        del self.resumed[key]
                    else:
                        self.resumed[key] = ep._replace(receipt=r.stamp)
        if (self.unsafe or self.disabled or prior&1 or call.method!='GET' or call.kind!=CATALOG):
            return (base,)+(prior,)*5
        self.required, verified = self.eligible(self.lines,at,call)
        loose = (len(self.lines)==2 and call.before in self.lines and
                 all(x.service==call.service and x.opened>=0 and x.receipt>=0
                     and 0<at-x.last<=GAP for x in self.lines.values()))
        renewed,_ = self.eligible(self.resumed,at,call)
        return (base,prior,prior|int(loose),prior|int(bool(self.required)),
                prior|int(bool(self.required and verified)),
                prior|int(bool(self.required or renewed)))
