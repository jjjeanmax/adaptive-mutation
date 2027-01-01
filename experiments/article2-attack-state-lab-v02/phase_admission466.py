"""Pre-read estimates from a serial service admission, with no sender log.

The trusted in-process service binds a fresh Lane per enrollment. Only its
current accepted call may be observed or finished. Not a network authenticator.
"""
from functools import lru_cache
from collections import defaultdict, Counter

from phase_request_graph402 import _check_op, _check_code, OPS
from phase_finite464f import _grid
from phase_balance464d import Segment
from phase_preflight464e import Emissions, infer
from phase_lag465c import Reader


class Reduced:
    """Compare with a filter that never retains the previous phase."""
    def __init__(self,lines):
        # T contains target labels, but its source is a token, even in smoothing.
        lines=tuple(tuple(line) for line in lines)
        options=Emissions(Segment(lines,phase=False),lines).options
        kinds=sorted({o for line in lines for o,k,q in line})
        tokens={None}|{(o,k) for line in lines for o,k,q in line}
        rows={v:{(u,q):p for o in kinds for u,q,p in options(v,o,None)}
              for v in tokens}
        counts=defaultdict(Counter)
        for line in lines:
            history=[None]
            for i,(o,k,q) in enumerate(line):
                for gap in range(1,min(8,i)+1):
                    counts[gap,history[i-gap]][((o,k),q)]+=1
                history.append((o,k))

        @lru_cache(maxsize=1024)
        def row(v,gap):
            p=rows[v]
            for _ in range(gap):
                mass=Counter()
                for (u,_),w in p.items():
                    mass[u]+=w
                p={z:sum(w*rows[u][z] for u,w in mass.items()) for z in p}
            n=counts.get((gap,v))
            if not n:
                return p
            return {z:(n[z]+p[z])/(1+n.total()) for z in p}

        @lru_cache(maxsize=128)
        def make(gap,unused):
            if not gap:
                return options
            @lru_cache(maxsize=4096)
            def choices(v,op,code):
                return tuple((u,q,w) for (u,q),w in row(v,gap).items()
                             if u[0]==op and (code is None or u[1]==code))
            return choices
        self.options=make


def compile_lag(lines,model,*,units=64,max_gap=4,cap=8192):
    """Quantize only between calls. Visible calls require a complete return."""
    if (type(units) is not int or units<1 or type(cap) is not int or cap<1 or
            type(max_gap) is not int or not 0<=max_gap<=8):
        raise ValueError('invalid compilation bounds')
    alphabet={op:set() for op in OPS}
    for line in lines:
        for op,code,_ in line:
            alphabet[op].add(code)
    table=[]
    pending=[]
    index={}
    def intern(weights):
        key=_grid(weights,units)
        if key not in index:
            if len(pending)>=cap:
                raise ValueError('state budget exceeded')
            index[key]=len(pending)
            pending.append(key)
        return index[key]
    intern({None:1.0})
    for key in pending:
        p={v:n/units for v,n in key}
        row=[]
        for gap in range(max_gap+1):
            options=model.options(gap,'phase')
            choices={}
            for op in sorted(OPS):
                _,answer=infer(options,p,op,None)
                follow={}
                for code in sorted(alphabet[op]):
                    follow[code]=intern(infer(options,p,op,code)[0])
                choices[op]=(answer[0],follow)
            row.append(choices)
        table.append(tuple(row))
    return tuple(table)


class Lane:
    """One trusted ingress. Enroll a new object for each new serial job."""
    __slots__=('serial','active','closed')

    def __init__(self):
        self.serial=0
        self.active=None
        self.closed=False

    def accept(self,op):
        _check_op(op)
        if self.closed or self.active is not None:
            raise ValueError('closed or busy lane')
        self.serial+=1
        self.active=(self.serial,op)
        return self.active

    def release(self,ticket):
        if ticket is None or self.active is not ticket:
            raise ValueError('not the current call')
        self.active=None

    def close(self):
        if self.active is not None:
            raise ValueError('service still busy')
        self.closed=True


class Observer:
    """Call only on visible admissions. A missed one cannot be credited later.

    'sender' is a diagnostic control. No external sequence enters other modes.
    Re-enrollment is required for lost synchrony or an unsupported gap.
    """
    def __init__(self,lane,model,mode):
        if type(lane) is not Lane or lane.serial or lane.closed:
            raise ValueError('must attach before first admission')
        if mode not in ('phase','sender','blind','power','simple','fast'):
            raise ValueError('unsupported mode')
        self.mode=mode
        self.lane=lane
        self.last=0
        self.pending=None
        self.invalid=False
        self.seen=None
        self.state=0
        self.gap=None
        if mode=='fast':
            self.table=model
        else:
            self.reader=Reader(model,'power' if mode=='power' else 'phase')

    def issue(self,ticket,sender=None):
        if ticket is None or ticket is not self.lane.active:
            raise ValueError('stale or foreign call')
        if self.pending is not None or self.seen is ticket:
            raise ValueError('duplicate or receipt still pending')
        rank,op=ticket
        if self.mode=='sender':
            if type(sender) is not int or sender<1:
                raise ValueError('invalid sender sequence')
            rank=sender
        elif sender is not None:
            raise ValueError('unexpected sender field')
        k=rank-self.last-1
        self.gap=0 if self.mode=='blind' else k
        self.last=rank
        self.seen=self.pending=ticket
        if self.invalid or k<0 or k>64 or (self.mode=='fast' and k>=len(self.table[0])):
            self.invalid=True
            return 63
        if self.mode=='fast':
            mask,self.follow=self.table[self.state][k][op]
            return mask
        return self.reader.begin(op,missing=self.gap)[0]

    def finish(self,ticket,code):
        if ticket is None or self.pending is not ticket or self.lane.active is not ticket:
            raise ValueError('unmatched return')
        _check_code(code)
        if not self.invalid:
            if self.mode=='fast':
                if code is None:
                    self.invalid=True
                self.state=self.follow.get(code,0)
            else:
                self.reader.finish(code)
        self.pending=None
