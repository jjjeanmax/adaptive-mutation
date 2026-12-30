"""Passive experiment 340R. Trusted serial lanes, no authority or state change.

The two feeds are complete per-token snapshots at issue, as in 329D.
They can repeat old facts. Never use a receipt with time equal to issue.
Reject a contradiction in any history. Never prune by state score.
"""
from collections import deque
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2] /
                      'experiments/article2-attack-state-lab-v02'))
from phase_request_arrival import Call, Result
from phase_request_denial_union import denial
from phase_request_epoch_quarantine import Isolated
from phase_request_fork_union import fork_open
from phase_request_handler_history import OPEN, UNKNOWN
from phase_request_history import key
from phase_request_ingress import ALL
from phase_request_open_rejoin import Receipt, Rotation, report


class Repeat:
    def __init__(self, factory):
        self.tracks = [Isolated(factory)]
        self.wait = deque()
        self.seen = {}
        self.pending = None
        self.reason = ''
        self.last = -1
        self.peak = 1
        self.lost = self.joined = self.ambiguous = self.held = 0

    def stop(self, why):
        self.reason = self.reason or why
        self.wait.clear()
        self.seen.clear()
        self.tracks.clear()
        return ALL

    @staticmethod
    def _lost(auth, ordinary):
        return type(auth) is tuple and not auth and ordinary is None

    def missing(self):
        return tuple(e[1].token for e, _, a, b in self.wait if self._lost(a,b))

    def _safe(self):
        return all(not (x.stop_all or x.unknown or x.failed or x.quarantine)
                   for x in self.tracks)

    def _observe(self, e, kind):
        mask = 0
        for t in self.tracks:
            answer = t.issue(e, subtype=kind)
            if type(answer) is not int or not 1 <= answer <= ALL:
                return self.stop('mask')
            mask |= answer
        return mask if self._safe() else self.stop('observation')

    def _finish(self, q, auth, ordinary):
        for t in self.tracks:
            if not t.finish(q.token, authorizations=auth, ordinary=ordinary):
                self.stop('closure')
                return

    def _consistent(self, at, snapshots):
        keys = self.missing()
        if len(set(keys)) != len(keys) or set(snapshots).difference(keys):
            return self.stop('snapshot')
        for e, _, auth, ordinary in self.wait:
            if not self._lost(auth, ordinary):
                continue
            q = e[1]
            pair = snapshots.get(q.token, ((), ()))
            if type(pair) is not tuple or len(pair)!=2:
                return self.stop('snapshot')
            old = self.seen.get(q.token, ((), ()))
            for prior, seq, cls in zip(old, pair, (Receipt, Rotation)):
                if type(seq) is not tuple or len(seq)>1:
                    return self.stop('snapshot')
                if prior and prior!=seq:
                    return self.stop('changed')
                if not seq:
                    continue
                r = seq[0]
                if (type(r) is not cls or type(r.received) is not int or
                        r.token != q.token or r.before != q.before or not key(r.after)
                        or not e[0] <= r.received < at):
                    return self.stop('receipt')
                if cls is Rotation and (type(r.service) is not int or
                        q.service != r.service or r.after==r.before):
                    return self.stop('conflict')
                if cls is Receipt and (type(r.status) is not int or
                        (r.status==401 and r.before != r.after)):
                    return self.stop('conflict')
            if all(pair) and report(q,e[0],at,*pair,allow_missing_kind=True) is None:
                return self.stop('conflict')
            self.seen[q.token] = pair

    def _resolve(self, at, snapshots):
        self._consistent(at, snapshots)
        while self.wait and not self.reason:
            e, kind, auth, ordinary = self.wait[0]
            q = e[1]
            if self._lost(auth, ordinary):
                receipts, rotations = self.seen[q.token]
                one = report(q, e[0], at, receipts, rotations, allow_missing_kind=True)
                ambiguous = denial(q, e[0], at, receipts, rotations)
                if one is None and ambiguous is None:
                    if receipts and rotations:
                        return self.stop('conflict')
                    return
                if ambiguous is None:
                    self._finish(q, (one,), None)
                else:
                    if len(self.tracks)*3 > 9:
                        return self.stop('branches')
                    children = []
                    for t in self.tracks:
                        try:
                            opened, unknown, denied = t, fork_open(t), fork_open(t)
                        except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
                            return self.stop('copy')
                        children.extend((opened, unknown, denied))
                    lanes = [x for t in children for x in t.mail]
                    if len(set(lanes)) != len(lanes):
                        return self.stop('alias')
                    self.tracks = children
                    self.peak = max(self.peak,len(children))
                    self.ambiguous += 1
                    for j,t in enumerate(children):
                        if j % 3 == 0:
                            ok = t.finish(q.token, authorizations=(ambiguous,))
                        else:
                            status = None if j%3==1 else 401
                            payload = Result(q.token,q.before,status,False),None,None
                            ok = t.finish(q.token, ordinary=payload)
                        if not ok:
                            return self.stop('alternative')
                if self.reason:
                    return
                self.seen.pop(q.token)
                self.joined += 1
            else:
                self._finish(q,auth,ordinary)
            if self.reason:
                return
            self.wait.popleft()
            if self.wait:
                self._observe(*self.wait[0][:2])

    def issue(self, e, *, subtype=None, snapshots=None):
        if self.pending is not None:
            self.stop('order')
            raise ValueError('pending')
        self.pending = e, subtype
        if self.reason:
            return ALL
        if (type(e) is not tuple or len(e)!=6 or type(e[0]) is not int or
                e[0]<0 or e[0]<self.last or type(e[1]) is not Call or not key(e[1].token)):
            return self.stop('event')
        self.last = e[0]
        if self.wait:
            if snapshots is not None and type(snapshots) is not dict:
                return self.stop('snapshot')
            self._resolve(e[0],snapshots or {})
            if self.reason:
                return ALL
            if self.wait:
                if len(self.wait) >= 9:
                    return self.stop('buffer')
                self.held += 1
                return ALL
        return self._observe(e,subtype)

    def finish(self, token, *, authorizations=None, ordinary=None):
        if self.pending is None:
            self.stop('order')
            raise ValueError('no request')
        e, kind = self.pending
        self.pending = None
        if self.reason:
            return
        q = e[1]
        if not key(token) or q.token != token:
            self.stop('token')
            return
        lost = self._lost(authorizations,ordinary)
        if lost:
            self.lost += 1
            if (q.kind not in (OPEN,UNKNOWN) or q.method!='POST' or
                    type(q.kind) is not int):
                self.stop('type')
                return
            if len(self.missing()) >= 4:
                self.stop('overflow')
                return
        if self.wait or lost:
            self.wait.append((e,kind,authorizations,ordinary))
        else:
            self._finish(q,authorizations,ordinary)
