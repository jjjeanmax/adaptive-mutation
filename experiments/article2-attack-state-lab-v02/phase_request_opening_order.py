"""Study 301C: immediate relationships on a verified binding, not authority to act.

Use the authenticated, serial input contract of AccessRoute. Unknown credentials,
missing receipts and invalid ordering do not create evidence. The singleton
alternative is a research comparison, never a permission to execute a request.
"""
from typing import NamedTuple
from phase_request_access_route import AccessRoute, ACCESS, BOTH, REPEAT
from phase_request_confirmed_catalog import ConfirmedCatalog
from phase_request_two_lines import GAP

OPENED, ISSUED, LINKED, READ = range(1,5)


class Decisions(NamedTuple):
    previous: int
    second: int
    wide: int
    fixed: int
    wide_second: int
    fixed_second: int
    signal: int


def decide(mask, linked, reread):
    more = mask | 9 if reread else mask
    return Decisions(mask,more,mask|1 if linked else mask,1 if linked else mask,
                     more|1 if linked else more,1 if linked else more,
                     int(linked)+2*int(reread))


class OpeningOrder:
    def __init__(self):
        self.route = AccessRoute()
        self.repeat = ConfirmedCatalog()
        self.path = {}
        self.current = None

    @property
    def stopped(self):
        return self.route.stopped or self.repeat.stopped

    def issue(self, mask, at, q, receipts=(), *, changed=False, subtype=None):
        info = self.route.issue(mask,at,q,receipts,changed=changed,subtype=subtype)
        self.repeat.issue(mask,at,q,receipts,changed=changed)
        if changed or self.stopped:
            self.path.clear()
        if self.stopped:
            return decide(mask,False,False)
        call,op,source,tied = self.route.pending
        progress = self.path.pop(call.before,None) if not tied else None
        if not source or not info.evidence & ACCESS:
            progress = None
        linked = bool((progress==LINKED and info.evidence==(ACCESS|BOTH)
                       and op in ('C','H','J','R')) or
                      (progress==READ and info.evidence==(ACCESS|BOTH|REPEAT) and op=='C'))
        _,last,collision = self.repeat.pending
        repeated = bool(mask==2 and op=='C' and not collision and last and
                        last.opened and last.reads>=1 and 0<at-last.at<=GAP)
        self.current = call,op,progress
        return decide(mask,linked,repeated)

    def close(self, result, witness=None, *, verified=False):
        self.route.close(result,witness,verified=verified)
        self.repeat.close(result,witness,verified=verified)
        if self.stopped:
            self.path.clear()
            return
        q,op,progress = self.current
        self.current = None
        row = self.route.last.get(result.after)
        if not row or not row.opened or row.retry or row.token!=q.token:
            return
        advance = None
        if op=='O':
            advance = OPENED
        elif op=='H' and progress==OPENED and row.handed:
            advance = ISSUED
        elif op=='J' and progress==ISSUED and row.routed:
            advance = LINKED
        elif op=='C' and progress==LINKED and row.read:
            advance = READ
        if advance is not None:
            self.path[result.after] = advance
