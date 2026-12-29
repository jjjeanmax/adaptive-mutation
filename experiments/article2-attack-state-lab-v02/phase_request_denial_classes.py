"""Passive experiment 311. No decision from this class grants access.

Two serial, trusted client lines. Opaque keys and request IDs must be unique
on their respective lifetimes. Report any source discontinuity as changed=True.
Current outcomes first appear in close(). A partial prefix can make an
ordinary execution appear hostile, or the reverse.
"""
from collections import deque
from typing import NamedTuple

from phase_request_access_route import AccessRoute, ACCESS
from phase_request_two_lines import GAP, DEPTH, ALL

C, X, T, MISSING = 1, 2, 4, 8
BOTH = C | X
ARMS = ('base', 'opened', 'no_retry', 'single', 'routine', 'survey', 'keep_route', 'combined')


def evidence(op, status):
    if op=='?' or type(status) is not int:
        return MISSING
    if status==401:
        return {'C':C,'X':X,'O':T}.get(op,0)
    return 0


class Snapshot(NamedTuple):
    flags: int
    only_reads: bool = True
    read: bool = False


def compare(mask, snap, op):
    if not snap or op not in ('C','H','J','R') or mask==ALL:
        return (mask,)*len(ARMS)
    flags = snap.flags
    no_retry = not flags & T
    single = not flags & MISSING and flags & BOTH != BOTH
    routine = single and (no_retry or not flags & BOTH)
    survey = (op=='C' and mask==25 and snap.read and snap.only_reads
              and flags==(BOTH|T))
    return (mask, 1, 1 if no_retry else mask, 1 if single else mask,
            1 if routine else mask, 8 if survey else mask,
            24 if survey else mask, 8 if survey else 1 if routine else mask)


class DenialClasses:
    def __init__(self):
        self.route = AccessRoute()
        self.hist = {}
        self.bound = {}
        self.current = None

    @property
    def stopped(self):
        return self.route.stopped

    def clear(self):
        self.hist.clear()
        self.bound.clear()
        self.current = None

    def issue(self, mask, at, q, receipts=(), *, changed=False, subtype=None):
        info = self.route.issue(mask,at,q,receipts,changed=changed,subtype=subtype)
        if changed or self.stopped:
            self.clear()
        if self.stopped:
            return compare(mask,None,None)
        _,op,source,tied = self.route.pending
        chain = self.hist.pop(q.before,deque(maxlen=DEPTH))
        if chain and not 0<at-chain[-1][0]<=GAP:
            chain.clear()
        snap = self.bound.pop(q.before,None)
        if not source or not info.evidence & ACCESS or tied:
            snap = None
        self.current = q,op,chain,snap,tied
        return compare(mask,snap,op)

    def close(self, result, witness=None, *, verified=False):
        self.route.close(result,witness,verified=verified)
        if self.stopped:
            self.clear()
            return
        q,op,chain,snap,tied = self.current
        self.current = None
        if result.after in self.hist or result.after in self.bound or len(self.hist)>=2:
            self.route._stop()
            self.clear()
            return
        row = self.route.last.get(result.after)
        known = row and row.opened and row.token==q.token and not tied
        if op=='O' and known and q.before!=result.after:
            flags = 0
            for _,site,value in chain:
                if site==q.service:
                    flags |= value
            self.bound[result.after] = Snapshot(flags)
            chain.clear()
        elif known and snap and op in ('C','H','J','R'):
            self.bound[result.after] = Snapshot(snap.flags,snap.only_reads and op=='C',
                                                 snap.read or op=='C')
        elif q.before!=result.after:
            chain.clear()
            chain.append((self.route.now,q.service,MISSING))
        if tied:
            chain.clear()
            chain.append((self.route.now,q.service,MISSING))
        else:
            chain.append((self.route.now,q.service,evidence(op,result.status)))
        self.hist[result.after] = chain
