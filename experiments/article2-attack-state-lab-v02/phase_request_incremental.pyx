# cython: language_level=3
"""Read-only, two-line estimator. One trusted producer, ordered clock.

The next operation and the current completion are never available at issue.
Retain two histories, each of at most 48 observations. Retain the set of
consumed tokens and retired aliases for the lifetime of the session. A new
session needs a new estimator. Unsupported or corrupt inputs invalidate it.
"""
from phase_request_arrival import Call, Result, Seen
from phase_request_opening_scope import Change
from phase_request_outcome_history import Note
from phase_request_continuation import Continuation
from phase_request_dispatch_tree import compile_tree
from phase_request_checked_history import CheckedHistory
from phase_request_completion_set import CompletionModel

cdef enum:
    DEPTH = 48
    KINDS = 7
    GAP = 250000000
    OPEN = 3
    FORWARD = 4
    REMOTE = 5
    POST = 1
    ALL = 63

ctypedef long long Stamp
cdef Stamp MAXIMUM = 500000000000000000
cdef object EMPTY = Continuation(63,63,63,63,63)


cdef inline bint key(object x):
    return type(x) is str and 0<len(x)<=128 and bool(x.strip())


cdef inline bint number(object x):
    return type(x) is int and 0<=x<=MAXIMUM


cdef struct Row:
    Stamp service
    int verb, mark, kind


cdef struct Line:
    Row rows[48]
    int n
    Stamp last, transfer
    int interrupted, verb, ticks
    Stamp start, scale
    Stamp resource, opened, post_start, trail
    int failures, distance
    int retry, scoped, first
    Stamp reg_service, reg_at


cdef inline Row* past(Line* p,int d) noexcept:
    return &p.rows[p.n-1-d]


cdef int feature(int i,Line* p,int n,int verb,Stamp service,int kind) noexcept:
    cdef int j,k,v,limit,result=0
    if i==0:
        return verb
    if i<=2:
        limit=4 if i==1 else 6
        while result<n and result<limit:
            if (past(p,result).verb!=verb if i==1 else past(p,result).service!=service):
                break
            result+=1
        return result
    if i<15:
        j=(i-3)//3
        if j>=n:
            return -1
        v=(i-3)%3
        return (past(p,j).verb if not v else past(p,j).mark if v==1
                else past(p,j).service==service)
    if i<23:
        v=(i-15)%4
        for j in range(n):
            if (past(p,j).verb==1 if i<19 else j==0 or past(p,j).verb!=past(p,j-1).verb):
                if not v:
                    return past(p,j).mark if i<19 else past(p,j).verb
                v-=1
        return -1
    if i<33:
        v=(i-23)%5
        limit=min(n,4 if i<28 else 12)
        for j in range(limit):
            if not v:
                for k in range(j):
                    if past(p,j).service==past(p,k).service:
                        break
                else:
                    result+=1
            elif v==1:
                result+=past(p,j).verb
            else:
                result+=past(p,j).mark==v-2
        return result
    j=(i-33)//KINDS
    v=(i-33)%KINDS
    return (kind==v if j==0 else j<=n and past(p,j-1).kind==v)


cdef inline int infer(tuple nodes,int root,Line* p,int n,int verb,Stamp service,int kind,int side):
    cdef int i,v,j
    if not kind:
        for j in range(min(n,4)):
            if past(p,j).kind:
                break
        else:
            return ALL
    while True:
        i,branch=nodes[root]
        if i<0:
            return branch[side]
        v=feature(i,p,n,verb,service,kind)
        root=branch[v]


cdef inline void add(Line* p,Row value) noexcept:
    cdef int j
    if p.n==DEPTH:
        for j in range(1,DEPTH):
            p.rows[j-1]=p.rows[j]
    else:
        p.n+=1
    p.rows[p.n-1]=value


cdef void transition(Line* p,Stamp tick,int verb,Stamp service,int kind,int status,
                     object witness,bint rotated,bint checked,bint same) noexcept:
    # Binding changes and reported results are observed only after close.
    cdef int event=0
    cdef bint retry=p.retry and same and p.reg_service==service and 0<tick-p.reg_at<=GAP
    p.retry=p.first=0
    if verb and (kind==OPEN or (not kind and witness is not None)):
        if not rotated:
            if witness is not True and not 200<=status<300:
                p.retry=1
                p.scoped=checked and witness is False and status in (-1,401)
        elif retry and witness is True and status in (-1,200):
            p.first=1
        p.reg_at=tick
        p.reg_service=service
    if tick-p.trail>GAP or p.trail<0:
        p.opened=p.resource=p.post_start=-1
        p.distance=p.failures=0
    if not verb:
        if witness is None and kind!=OPEN:
            event=3
        p.post_start=-1
    else:
        if p.post_start<0:
            p.post_start=tick
        if witness is None:
            if not rotated and (kind not in (0,OPEN) or
                    (not kind and status==-1 and p.opened>=0 and p.resource==service)):
                event=3
        elif kind in (0,OPEN) and witness==rotated and (status==-1 or status==(200 if rotated else 401)):
            event=2 if rotated else 1
    p.trail=tick
    if event==1:
        p.failures=min(3,p.failures+1) if p.resource==service else 1
        p.resource=service
        p.opened=-1
        p.distance=0
    elif event==2 and p.failures==3 and p.resource==service:
        p.failures=p.distance=0
        p.opened=tick
    elif event==3 and p.opened>=0 and p.distance+4<DEPTH:
        p.distance+=1
    else:
        p.opened=p.resource=-1
        p.distance=p.failures=0

cdef class Incremental:
    cdef tuple nodes
    cdef int root
    cdef dict rules, live, aliases, proofs
    cdef set seen, retired
    cdef list groups, slots, reg_keys
    cdef Line lines[2]
    cdef Line shadow[2]
    cdef int verbs[2]
    cdef bint complete, changed
    cdef object pending
    cdef Stamp tick
    cdef readonly bint broken

    def __init__(self, tree, rules):
        self.nodes,self.root=compile_tree(tree)
        self.rules=CheckedHistory(CompletionModel(tree),rules).rules
        self.tick=-1
        self.pending=None
        self.live,self.aliases,self.proofs={},{},{}
        self.seen,self.retired=set(),set()
        self.slots,self.groups,self.reg_keys=[[],[]],[[],[]],[None,None]
        for j in range(2):
            self.lines[j].last=self.lines[j].transfer=self.lines[j].trail=-1
            self.lines[j].reg_at=self.lines[j].verb=-1

    cdef object stop(self):
        self.broken=True
        self.pending=None
        self.proofs.clear()
        return EMPTY

    cdef void commit(self,int k) except *:
        cdef Line* p=&self.lines[k]
        cdef list group=self.groups[k], slots=self.slots[k]
        cdef int n=len(group), v, kind, status, mark, method=-1
        cdef bint rotated, corroborated, mix=False
        cdef Stamp service, tick=self.tick
        cdef Row item
        if n==0:
            return
        if tick-p.last>GAP:
            slots.clear()
            p.n=p.ticks=p.interrupted=0
        p.transfer=-1
        for q,r,witness,width,source in group:
            rotated=q.before!=r.after
            entry=self.live.pop(q.before,None)
            if entry is None or rotated:
                entry=(k,q.token,tick,False)
            self.live[r.after]=entry
            service=q.service
            v=q.method=='POST'
            kind=q.kind
            status=-1 if r.status is None else r.status
            mark=0 if status==-1 else 1 if 200<=status<300 else 2
            if n==1:
                transition(p,tick,v,service,kind,status,witness,rotated,source,
                           self.reg_keys[k]==q.before)
                self.reg_keys[k]=r.after
            else:
                p.opened=p.resource=p.post_start=p.trail=-1
                p.failures=p.distance=0
                p.retry=p.first=0
            if (v and witness is not None and kind in (0,OPEN) and rotated==witness
                    and (status==-1 or status==(200 if rotated else 401))):
                kind=OPEN
                mark=1 if rotated else 2
            if method<0:
                method=v
            elif v!=method:
                mix=True
            if n==1 and v and kind==FORWARD and mark==1 and r.joined:
                p.transfer=tick
            corroborated=(r.joined and witness is None and not rotated and
                          (not kind or kind==(FORWARD if v else REMOTE)) and mark!=2)
            if corroborated:
                mark=1
                kind=FORWARD if v else REMOTE
                if n==1 and v:
                    p.transfer=tick
            item=Row(service,v,mark,kind)
            add(p,item)
            slots.append((q.token,q.before,r.after,tick,mark,kind,width,0))
        if len(slots)>DEPTH:
            del slots[:len(slots)-DEPTH]
        if mix:
            p.verb=-1
            p.ticks=p.scale=p.interrupted=0
        elif not p.ticks or method!=p.verb:
            p.scale=p.last-p.start if p.ticks>=4 and not p.interrupted else 0
            p.interrupted=0
            p.start=tick
            p.ticks=1
            p.verb=method
        else:
            p.ticks+=1
        p.last=tick
        group.clear()

    cdef void apply_note(self,object note) except *:
        cdef int k,j,bits
        cdef Line* p
        cdef list slots
        cdef Stamp returned
        if (type(note) is not Note or not key(note.token) or not key(note.before)
                or not key(note.after) or type(note.ok) is not bool
                or not number(note.returned) or not number(note.received)
                or not note.returned<=note.received<self.tick):
            return
        returned=note.returned
        for k in range(2):
            p=&self.lines[k]
            if self.tick-p.last>GAP:
                continue
            slots=self.slots[k]
            for j in range(len(slots)-1,-1,-1):
                slot=slots[j]
                if slot[0]!=note.token:
                    continue
                if (slot[4] or slot[1]!=note.before or slot[2]!=note.after
                        or returned<slot[3]):
                    return
                bits=slot[7] | (1 if note.ok else 2)
                if slot[7]==bits:
                    return
                slots[j]=(*slot[:7],bits)
                p.rows[j].mark=0
                p.rows[j].kind=slot[5]
                info=slot[6]
                if info is not None and bits==(1 if info[0] else 2):
                    p.rows[j].mark=bits
                    if not slot[5]:
                        p.rows[j].kind=info[1]
                return

    cdef bint advance(self,Stamp at,tuple receipts,object notice,tuple notes) except -1:
        cdef int k
        if notice is not None and (self.changed or type(notice) is not tuple
                or len(notice)!=2 or not number(notice[0]) or not number(notice[1])
                or not notice[0]<=notice[1]<at):
            return False
        for k in range(2):
            self.commit(k)
            if notice is not None and self.lines[k].ticks:
                self.lines[k].interrupted=1
                self.lines[k].scale=0
        self.changed=self.changed or notice is not None
        self.tick=at
        for r in receipts:
            if (type(r) is not Seen or not key(r.token) or not key(r.after)
                    or not number(r.stamp) or r.stamp>=at):
                return False
            gate=self.live.get(r.after)
            if gate is not None and gate[1]==r.token and gate[2]<=r.stamp and not gate[3]:
                self.live[r.after]=(gate[0],gate[1],gate[2],True)
        for note in notes:
            self.apply_note(note)
        for k in range(2):
            self.verbs[k]=0
            self.shadow[k]=self.lines[k]
            if at-self.lines[k].last>GAP:
                self.shadow[k].n=0
        self.proofs.clear()
        self.complete=True
        return True

    cdef object predict(self,object q,int v,Stamp service,int kind,object proof,object change):
        cdef int k,n,mask=ALL,raw,alternative
        cdef Stamp at=self.tick,age=0,scale=0
        cdef bint fresh,solo,history,first,changed,transfer
        cdef Line* p
        entry=self.live.get(q.before)
        if entry is None:
            self.complete=False
            if (proof is not None and self.proofs.get(q.before) is proof and not v and kind):
                k=self.aliases[q.before]
                p=&self.shadow[k]
                if (p.n and past(p,0).verb and past(p,0).mark==1 and
                        past(p,0).service==service and past(p,0).kind==OPEN):
                    raw=infer(self.nodes,self.root,p,p.n,v,service,kind,1)
                    if raw and not (raw & (raw-1)):
                        mask=raw
            return Continuation(mask,mask,mask,mask,mask)
        k=entry[0]
        self.verbs[k]|=1<<v
        if not entry[3]:
            return EMPTY
        p=&self.lines[k]
        fresh=0<at-p.last<=GAP
        solo=not self.groups[k]
        history=self.complete and self.verbs[k]==1<<v
        n=p.n if fresh else 0
        raw=mask=infer(self.nodes,self.root,p,n,v,service,kind,0)
        if fresh and history:
            if v==p.verb:
                age=at-p.start
                scale=p.scale
            elif p.ticks>=4:
                scale=p.last-p.start
            if p.interrupted:
                scale=0
            if mask in (2,4,8,16) and (10*age>=9*scale if scale else mask==2 and age>=1985111060):
                mask|=(mask<<1)|1
            if (mask==49 and solo and v and kind==FORWARD and p.transfer==p.last):
                mask=16
        if p.trail>=0 and 0<at-p.trail<=GAP:
            if v:
                if (mask==4 and p.failures==3 and p.resource==service and
                        p.post_start>=0 and at-p.post_start>=1704883532):
                    mask|=8
            elif p.opened>=0:
                first=p.distance==0 and p.resource==service
                changed=change is not None and change.service==p.resource and p.opened<change.ended
                if first:
                    mask|=8
                if changed:
                    mask|=2
                if mask==10 and first and not changed and solo and not kind:
                    mask=8
        alternative=mask
        if (not v and solo and p.first and p.reg_service==service and
                self.reg_keys[k]==q.before and 0<at-p.reg_at<=GAP):
            alternative|=1
            if not p.scoped:
                mask|=1
        if mask==49 and v and not kind and solo and history and fresh:
            transfer=(p.transfer==p.last and p.n>0 and past(p,0).service==service and
                      past(p,0).verb and past(p,0).mark==1 and past(p,0).kind==FORWARD
                      and self.slots[k][-1][2]==q.before and
                      not (change is not None and change.service==service and change.ended>=p.last))
            return Continuation(mask,16 if transfer and raw==16 else mask,
                                16 if transfer else mask,16 if raw==16 else mask,
                                16 if transfer and raw==16 else alternative)
        return Continuation(mask,mask,mask,mask,alternative)

    def continuation(self,at,q,receipts=(),*,notes=(),notice=None,change=None,proof=None):
        if (self.broken or self.pending is not None or not number(at) or at<self.tick
                or type(q) is not Call or not key(q.token) or not key(q.before)
                or q.token in self.seen or type(q.method) is not str
                or q.method not in ('GET','POST') or not number(q.service)
                or not number(q.kind) or q.kind>=KINDS
                or type(receipts) is not tuple or type(notes) is not tuple):
            return self.stop()
        if change is not None and (type(change) is not Change or not number(change.service)
                or not number(change.ended) or not number(change.received)
                or not change.ended<=change.received<at):
            return self.stop()
        if at>self.tick:
            if not self.advance(at,receipts,notice,notes):
                return self.stop()
        elif (receipts or notes or notice is not None or
              len(self.groups[0])+len(self.groups[1])>=4096):
            return self.stop()
        if q.before in self.retired or (q.before not in self.aliases and len(self.aliases)>=2):
            return self.stop()
        self.pending=q
        self.seen.add(q.token)
        return self.predict(q,q.method=='POST',q.service,q.kind,proof,change)

    def close(self,result,witness=None,*,size=None,access_source=False):
        cdef int k,mark
        cdef Row item
        q=self.pending
        if (self.broken or q is None or type(result) is not Result or not key(result.token)
                or result.token!=q.token or not key(result.after)
                or (witness is not None and type(witness) is not bool)
                or (result.status is not None and (type(result.status) is not int
                    or not 100<=result.status<600))
                or type(result.joined) is not bool or type(access_source) is not bool):
            self.stop()
            return None
        self.pending=None
        k=self.aliases.pop(q.before,len(self.aliases))
        if k>=2 or result.after in self.aliases or result.after in self.retired:
            self.stop()
            return None
        self.aliases[result.after]=k
        self.proofs.pop(q.before,None)
        rotated=q.before!=result.after
        if rotated:
            self.retired.add(q.before)
        width=self.rules.get((q.method,size)) if type(size) is int and size>=0 else None
        self.groups[k].append((q,result,witness,width,access_source))
        mark=0 if result.status is None else 1 if 200<=result.status<300 else 2
        item=Row(q.service,q.method=='POST',mark,q.kind)
        if (item.verb and witness is not None and item.kind in (0,OPEN) and rotated==witness
                and (result.status is None or result.status==(200 if rotated else 401))):
            item.kind=OPEN
            item.mark=mark=1 if rotated else 2
        add(&self.shadow[k],item)
        if rotated and item.verb and item.kind==OPEN and mark==1 and witness is not False:
            proof=object()
            self.proofs[result.after]=proof
            return proof
        return None
    def snapshot(self):
        cdef int j,k
        cdef Line* p
        records=[]
        for k in range(2):
            p=&self.lines[k]
            records.append(([(p.rows[j].verb,p.rows[j].mark,p.rows[j].service*7+p.rows[j].kind) for j in range(p.n)], p.last,p.transfer,
             (p.trail,p.resource,p.failures,p.opened,p.distance,p.post_start),
             (p.verb,p.start,p.ticks,p.scale,p.interrupted)))
        return records
