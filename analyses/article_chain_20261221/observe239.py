"""Read one group at a time. No import of phase labels or evaluation code."""
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from phase_request_dispatch_tree import DispatchModel
from phase_request_paired import PairedHistory, Retained, close_group
from phase_request_worker_history import Call, Result, Seen, GAP, operation
from phase_request_opening_scope import Change
from phase_request_task_intake import UNKNOWN


def require(ok):
    if not ok:
        raise ValueError('invalid passive observation or chronology')


def fields(row, names):
    require(type(row) is dict and row.keys()==set(names.split()))


def ident(x):
    require(type(x) is str and re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',x))
    return x


def num(x,minimum=0):
    require(type(x) is int and minimum <= x < (1<<63))
    return x


def job(row):
    return ident(row['task']),num(row['version'],1),ident(row['attempt'])


def model():
    return DispatchModel(json.loads((HERE/'model222.json').read_bytes()))


class Session:
    """One namespace, at most two immutable task histories and one service change."""
    def __init__(self,session,u,model,*,original=False):
        require(type(original) is bool)
        self.original = original
        self.completed = {}
        self.conflicts = 0
        self.claimed = {}
        self.session = ident(session)
        self.margin = 2*num(u)
        self.tracker = PairedHistory(model)
        self.kept = Retained()
        self.pending = self.change = None
        self.last = self.closed = -1
        self.origins = {}
        self.owners = {}
        self.ended = set()
        self.seen = set()
        self.current = {}
        self.valid_until = {}
        self.by_owner = {}
        self.gap = False
        self.failed = False

    def feed(self,row):
        require(not self.failed)
        self.failed = True
        require(type(row) is dict and row.get('session')==self.session)
        at = num(row.get('at'))
        require(at>=self.last)
        self.last = at
        op = row.get('op')
        out = []
        if op=='issue':
            out = self._issue(row,at)
        elif op=='close':
            self._close(row,at)
        elif op=='bind':
            fields(row,'op session at token task version attempt issued until method service')
            token = ident(row['token'])
            require(token not in self.seen)
            owner = job(row)
            issued, until = num(row['issued']),num(row['until'])
            require(issued<=at and issued<until)
            require(row['method'] in ('GET','POST'))
            signature = (row['method'],num(row['service']))
            self.origins.setdefault(token,[]).append((owner,issued,at,until,signature))
        elif op=='end':
            fields(row,'op session at task version attempt ended')
            owner = job(row)
            require(num(row['ended'])<=at and owner not in self.ended)
            self.ended.add(owner)
            self.current.pop(owner,None)
            for key in self.by_owner.pop(owner,()):
                if key in self.valid_until:
                    self.valid_until[key] = min(self.valid_until[key],row['ended'])
        elif op=='gap':
            fields(row,'op session at')
            self.gap = True
            self._expire(at)
            for token in self.claimed:
                self.valid_until.pop((self.session,token),None)
            self.claimed.clear()
            self.pending = None
        else:
            raise ValueError('unknown message')
        self.failed = False
        return out

    def _expire(self, at):
        for token,_ in self.current.values():
            key = self.session,token
            self.valid_until[key] = min(self.valid_until[key],at)
        self.current.clear()

    def active(self, owner, token, at):
        """Check applicability on this clock. No next request is required."""
        if self.failed or self.gap or num(at)<self.last or type(owner) is not tuple:
            return False
        if len(owner)!=3 or type(owner[1]) is not int or not all(type(x) is str for x in owner[::2]):
            return False
        self.last = at
        link = self.current.get(owner)
        return bool(link and link[0]==token and self.tracker.tick+self.margin<at
                    and at+self.margin<link[1])

    def _binding(self,q,at):
        entries = self.origins.pop(q.token,())
        if not entries:
            return 'absent',None,-1,0
        if len(entries)!=1:
            return 'conflict',None,-1,0
        (owner,issued,available,until,signature), = entries
        if signature != (q.method,q.service):
            return 'conflict',None,-1,0
        if owner in self.ended:
            return 'ended',None,-1,0
        if available+self.margin>=at or at+self.margin>=until:
            return 'late',None,-1,0
        if owner not in self.owners:
            if any(owner[:2]==previous[:2] for previous in self.owners):
                return 'conflict',None,-1,0
            return 'absent',None,-1,0
        return 'source',owner,self.owners[owner],min(until,at+GAP)

    def _issue(self,row,at):
        fields(row,'op session at calls receipts change')
        require(self.pending is None and type(row['calls']) is list and 1<=len(row['calls'])<=4096)
        require(type(row['receipts']) is list and at>self.tracker.tick)
        if self.closed>=0 and self.closed+self.margin>=at:
            self.gap = True
        receipts = []
        for r in row['receipts']:
            fields(r,'token after available')
            receipt = Seen(ident(r['token']),ident(r['after']),num(r['available']))
            require(receipt.stamp+self.margin<at)
            if not self.gap:
                previous = self.completed.pop(receipt.token,None)
                require(previous is not None and previous[0]==receipt.after)
                require(previous[1]<=receipt.stamp)
                if self.original:
                    require(previous[1]+self.margin<receipt.stamp)
            receipts.append(receipt)
        notice = None
        c = row['change']
        if c is not None:
            fields(c,'service ended available')
            require(self.change is None)
            self.change = Change(num(c['service']),num(c['ended']),num(c['available']))
            require(self.change.ended<=self.change.received and self.change.received+self.margin<at)
            notice = self.change.ended,self.change.received
        calls, bindings = [], []
        for x in row['calls']:
            fields(x,'token before method service kind available')
            require(num(x['available'])<=at and operation(x['method'],num(x['service']),x['kind']))
            if self.original and x['available']+self.margin>=at:
                self.gap = True
            q = Call(ident(x['token']),ident(x['before']),x['method'],x['service'],x['kind'])
            require(q.token not in self.seen)
            self.seen.add(q.token)
            calls.append(q)
            bindings.append(self._binding(q,at))
        calls = tuple(calls)
        lanes = tuple(x[2] for x in bindings)
        if self.gap:
            masks = [UNKNOWN]*len(calls)
        else:
            masks = self.tracker.estimate(self.kept,at,calls,tuple(receipts),lanes,notice,self.change)
        self.pending = at,calls
        output = []
        self._expire(at)
        for q,pair,(state,owner,lane,until) in zip(calls,masks,bindings,strict=True):
            if self.gap:
                state,owner = 'absent',None
            elif state=='source':
                entry = self.tracker.live.get(q.before)
                live = self.tracker.live.values()
                conflict = (entry is None or not entry[3] or
                            not 0 < at-self.tracker.last[lane] <= GAP or
                            (entry[0]!=lane and (len(calls)!=1 or len(self.tracker.live)!=2 or
                              not all(e[3] for e in live) or
                              not 0 < at-self.tracker.last[entry[0]] <= GAP)))
                if conflict:
                    state,owner = 'conflict',None
            if lane>=0 and lanes.count(lane)>1:
                state,owner = 'conflict',None
            if state in ('ended','conflict','late'):
                pair = UNKNOWN
            if owner is not None:
                self.claimed[q.token] = owner
                self.current[owner] = (q.token,until)
                key = self.session,q.token
                self.valid_until[key] = until
                self.by_owner.setdefault(owner,[]).append(key)
            task,version,attempt = owner if owner is not None else (None,None,None)
            output.append(dict(session=self.session,token=q.token,at=at,method=q.method,
                               service=q.service,task=task,version=version,attempt=attempt,binding=state,
                               main=pair[0],fixed=pair[1]))
        return output

    def _close(self,row,at):
        fields(row,'op session at results')
        require(self.pending is not None and type(row['results']) is list)
        tick,shown = self.pending
        if self.original:
            require(tick+self.margin<at)
        calls, results, witnesses, owners = [], [], [], []
        for q,x in zip(shown,row['results'],strict=True):
            fields(x,'token before after status joined witness task version attempt')
            require(x['token']==q.token and (x['witness'] is None or type(x['witness']) is bool))
            require(type(x['joined']) is bool)
            require(x['status'] is None or 100<=num(x['status'])<600)
            calls.append(q._replace(before=ident(x['before'])))
            results.append(Result(q.token,ident(x['after']),x['status'],x['joined']))
            witnesses.append(x['witness'])
            owners.append(None if x['task'] is x['version'] is x['attempt'] is None else job(x))
        self.pending = None
        self._expire(at)
        self.closed = at
        if self.gap:
            return
        def inconsistent():
            self.conflicts += 1
            self.gap = True
            for token in self.claimed:
                self.valid_until.pop((self.session,token),None)
            self.claimed.clear()

        if any(self.claimed[q.token] != owner for q,owner in zip(calls,owners,strict=True)
               if q.token in self.claimed):
            return inconsistent()
        for r in results:
            self.completed[r.token] = (r.after,tick)
        slots = close_group(self.tracker,self.kept,tick,tuple(calls),tuple(results),witnesses)
        for owner,lane in zip(owners,slots,strict=True):
            if owner is None:
                if lane in self.owners.values():
                    return inconsistent()
                continue
            if (self.owners.get(owner,lane)!=lane or
                    (owner not in self.owners and lane in self.owners.values())):
                return inconsistent()
            self.owners[owner] = lane
        self.claimed.clear()
