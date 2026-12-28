# cython: language_level=3
"""Dense variant of the frozen incremental estimator (265). One trusted producer, ordered clock.

The next operation and the current completion are never available at issue.
Retain two histories, each of at most 48 observations. Retain the set of
consumed tokens and retired aliases for the lifetime of the session. A new
session needs a new estimator. Unsupported or corrupt inputs invalidate it.
"""
# Access exact NamedTuple fields by position only after checking their schema.
from phase_request_arrival import Call, Result, Seen
from phase_request_opening_scope import Change
from phase_request_outcome_history import Note
from phase_request_continuation import Continuation
from phase_request_dispatch_tree import compile_tree
from phase_request_checked_history import CheckedHistory
from phase_request_completion_set import CompletionModel

if Call._fields != ('token', 'before', 'method', 'service', 'kind'):
    raise ImportError("wrong Call schema")
if Result._fields != ('token', 'after', 'status', 'joined'):
    raise ImportError("wrong Result schema")
if Note._fields != ('token', 'before', 'after', 'returned', 'received', 'ok'):
    raise ImportError("wrong Note schema")
if Change._fields != ('service', 'ended', 'received'):
    raise ImportError("wrong Change schema")
if Seen._fields != ("token", "after", "stamp"):
    raise ImportError("wrong Seen schema")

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
cdef object MAXIMUM = 500000000000000000
cdef tuple ANSWERS = tuple(Continuation(i,i,i,i,i) for i in range(64))
cdef object EMPTY = ANSWERS[ALL]


cdef inline bint key(object x):
    return type(x) is str and 0<len(x)<=128 and not x.isspace()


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
        if not v:
            return past(p,j).verb
        if v==1:
            return past(p,j).mark
        return past(p,j).service==service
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


# compile_tree validates the model and folds equivalent subtrees. Each
# non-leaf points strictly backwards. The last jump represents a missing lag.
from cpython.mem cimport PyMem_Malloc, PyMem_Free

cdef struct Node:
    int test
    int jump[14]


cdef class Table:
    cdef Node* data
    cdef int root

    def __cinit__(self, tree):
        nodes, root = compile_tree(tree)
        if not 0<=root<len(nodes)<=1_000_000:
            raise ValueError('invalid model size')
        self.root=root
        self.data=<Node*>PyMem_Malloc(len(nodes)*sizeof(Node))
        if self.data==NULL:
            raise MemoryError()
        for k,(test,values) in enumerate(nodes):
            if test==-1:
                if len(values)!=2 or not all(0<x<=ALL for x in values):
                    raise ValueError('invalid leaf')
            elif not (0<=test<68 and len(values)==14 and all(0<=x<k for x in values)):
                raise ValueError('invalid node')
            self.data[k].test=test
            for j,value in enumerate(values):
                self.data[k].jump[j]=value

    def __dealloc__(self):
        PyMem_Free(self.data)


cdef inline int infer(Node* nodes,int root,Line* p,int n,int verb,Stamp service,int kind,int side):
    cdef int i,v,j
    if not kind:
        for j in range(min(n,4)):
            if past(p,j).kind:
                break
        else:
            return ALL
    while True:
        i=nodes[root].test
        if i<0:
            return nodes[root].jump[side]
        v=feature(i,p,n,verb,service,kind)
        if v < -1 or v>12:
            return ALL
        root=nodes[root].jump[13 if v==-1 else v]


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
    cdef Table table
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
        self.table=Table(tree)
        self.root=self.table.root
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
            rotated=q[1]!=r[1]
            entry=self.live.pop(q[1],None)
            if entry is None or rotated:
                entry=(k,q[0],tick,False)
            self.live[r[1]]=entry
            service=q[3]
            v=q[2]=='POST'
            kind=q[4]
            status=-1 if r[2] is None else r[2]
            mark=0 if status==-1 else 1 if 200<=status<300 else 2
            if n==1:
                transition(p,tick,v,service,kind,status,witness,rotated,source,
                           self.reg_keys[k]==q[1])
                self.reg_keys[k]=r[1]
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
            if n==1 and v and kind==FORWARD and mark==1 and r[3]:
                p.transfer=tick
            corroborated=(r[3] and witness is None and not rotated and
                          (not kind or kind==(FORWARD if v else REMOTE)) and mark!=2)
            if corroborated:
                mark=1
                kind=FORWARD if v else REMOTE
                if n==1 and v:
                    p.transfer=tick
            item=Row(service,v,mark,kind)
            add(p,item)
            slots.append((q[0],q[1],r[1],tick,mark,kind,width,0))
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
        cdef int k,j,bits,first
        cdef Line* p
        cdef list slots
        cdef Stamp returned
        if (type(note) is not Note or not key(note[0]) or not key(note[1])
                or not key(note[2]) or type(note[5]) is not bool
                or not number(note[3]) or not number(note[4])
                or not note[3]<=note[4]<self.tick):
            return
        returned=note[3]
        # A recently confirmed token normally belongs to its current
        # line. A retired alias may require the other line and older slots.
        first=self.aliases.get(note[2],0)
        for k in (first,1-first):
            p=&self.lines[k]
            if self.tick-p.last>GAP:
                continue
            slots=self.slots[k]
            for j in range(len(slots)-1,-1,-1):
                slot=slots[j]
                if slot[0]!=note[0]:
                    continue
                if (slot[4] or slot[1]!=note[1] or slot[2]!=note[2]
                        or returned<slot[3]):
                    return
                bits=slot[7] | (1 if note[5] else 2)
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
            if (type(r) is not Seen or not key(r[0]) or not key(r[1])
                    or not number(r[2]) or r[2]>=at):
                return False
            gate=self.live.get(r[1])
            if gate is not None and gate[1]==r[0] and gate[2]<=r[2] and not gate[3]:
                self.live[r[1]]=(gate[0],gate[1],gate[2],True)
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
        entry=self.live.get(q[1])
        if entry is None:
            self.complete=False
            if (proof is not None and self.proofs.get(q[1]) is proof and not v and kind):
                k=self.aliases[q[1]]
                p=&self.shadow[k]
                if (p.n and past(p,0).verb and past(p,0).mark==1 and
                        past(p,0).service==service and past(p,0).kind==OPEN):
                    raw=infer(self.table.data,self.root,p,p.n,v,service,kind,1)
                    if raw and not (raw & (raw-1)):
                        mask=raw
            return ANSWERS[mask]
        k=entry[0]
        self.verbs[k]|=1<<v
        if not entry[3]:
            return EMPTY
        p=&self.lines[k]
        fresh=0<at-p.last<=GAP
        solo=not self.groups[k]
        history=self.complete and self.verbs[k]==1<<v
        n=p.n if fresh else 0
        raw=mask=infer(self.table.data,self.root,p,n,v,service,kind,0)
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
                changed=change is not None and change[0]==p.resource and p.opened<change[1]
                if first:
                    mask|=8
                if changed:
                    mask|=2
                if mask==10 and first and not changed and solo and not kind:
                    mask=8
        alternative=mask
        if (not v and solo and p.first and p.reg_service==service and
                self.reg_keys[k]==q[1] and 0<at-p.reg_at<=GAP):
            alternative|=1
            if not p.scoped:
                mask|=1
        if mask==49 and v and not kind and solo and history and fresh:
            transfer=(p.transfer==p.last and p.n>0 and past(p,0).service==service and
                      past(p,0).verb and past(p,0).mark==1 and past(p,0).kind==FORWARD
                      and self.slots[k][-1][2]==q[1] and
                      not (change is not None and change[0]==service and change[1]>=p.last))
            return Continuation(mask,16 if transfer and raw==16 else mask,
                                16 if transfer else mask,16 if raw==16 else mask,
                                16 if transfer and raw==16 else alternative)
        if mask==alternative:
            return ANSWERS[mask]
        return Continuation(mask,mask,mask,mask,alternative)

    def continuation(self,at,q,receipts=(),*,notes=(),notice=None,change=None,proof=None):
        if (self.broken or self.pending is not None or not number(at) or at<self.tick
                or type(q) is not Call or not key(q[0]) or not key(q[1])
                or q[0] in self.seen or type(q[2]) is not str
                or q[2] not in ('GET','POST') or not number(q[3])
                or not number(q[4]) or q[4]>=KINDS
                or type(receipts) is not tuple or type(notes) is not tuple):
            return self.stop()
        if change is not None and (type(change) is not Change or not number(change[0])
                or not number(change[1]) or not number(change[2])
                or not change[1]<=change[2]<at):
            return self.stop()
        if at>self.tick:
            if not self.advance(at,receipts,notice,notes):
                return self.stop()
        elif (receipts or notes or notice is not None or
              len(self.groups[0])+len(self.groups[1])>=4096):
            return self.stop()
        if q[1] in self.retired or (q[1] not in self.aliases and len(self.aliases)>=2):
            return self.stop()
        self.pending=q
        self.seen.add(q[0])
        return self.predict(q,q[2]=='POST',q[3],q[4],proof,change)

    def close(self,result,witness=None,*,size=None,access_source=False):
        cdef int k,mark
        cdef Row item
        q=self.pending
        if (self.broken or q is None or type(result) is not Result or not key(result[0])
                or result[0]!=q[0] or not key(result[1])
                or (witness is not None and type(witness) is not bool)
                or (result[2] is not None and (type(result[2]) is not int
                    or not 100<=result[2]<600))
                or type(result[3]) is not bool or type(access_source) is not bool):
            self.stop()
            return None
        self.pending=None
        k=self.aliases.pop(q[1],len(self.aliases))
        if k>=2 or result[1] in self.aliases or result[1] in self.retired:
            self.stop()
            return None
        self.aliases[result[1]]=k
        self.proofs.pop(q[1],None)
        rotated=q[1]!=result[1]
        if rotated:
            self.retired.add(q[1])
        width=self.rules.get((q[2],size)) if type(size) is int and size>=0 else None
        self.groups[k].append((q,result,witness,width,access_source))
        mark=0 if result[2] is None else 1 if 200<=result[2]<300 else 2
        item=Row(q[3],q[2]=='POST',mark,q[4])
        if (item.verb and witness is not None and item.kind in (0,OPEN) and rotated==witness
                and (result[2] is None or result[2]==(200 if rotated else 401))):
            item.kind=OPEN
            item.mark=mark=1 if rotated else 2
        add(&self.shadow[k],item)
        if rotated and item.verb and item.kind==OPEN and mark==1 and witness is not False:
            proof=object()
            self.proofs[result[1]]=proof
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
