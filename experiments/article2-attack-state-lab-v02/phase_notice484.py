"""Rare advance notices on a serial task. No clocks, tag features or current code.

Learned on *other-source* predictions. A notice can affect just one mask.
The phase and suffix machines both advance independently of its delivery.
"""
from collections import Counter, defaultdict
from phase_recency480c import Memory, SIZE, advance
from phase_request_graph402 import _check_code
from phase_scope467 import ALPHABET, _fit, _grid, infer


def shared(folds):
    """Emit only unanimous next labels supported by each training source.

    A pair is (response status, whether the past direct prediction was q0).
    The sender never sees the upcoming operation when preparing a message.
    """
    if len(folds)!=2 or not all(folds):
        raise ValueError('two nonempty sources required')
    banks = []
    for j,lines in enumerate(folds):
        control = Memory(folds[1-j],distinct=False)
        bank = defaultdict(Counter)
        for line in lines:
            tail = ()
            for i,(op,k,q) in enumerate(line[:-1]):
                _check_code(k)
                if k is None:
                    raise ValueError('missing training outcome')
                d = control.find(tail,i,op)[1]
                tail = advance(tail,op,False)
                bank[k,d==1][line[i+1][2]] += 1
        banks.append(bank)
    a,b = banks
    yes = {}
    for key in sorted(a.keys() & b.keys()):
        candidates = set(a[key]) | set(b[key])
        if len(candidates)==1:
            yes[key] = 1 << candidates.pop()
    return yes,banks


def phase_table(lines):
    _,options = _fit(lines,False)
    pending = [((None,64),)]
    index = {pending[0]:0}
    out = []
    for row in pending:
        weights = {v:k/64 for v,k in row}
        states = {}
        for op in sorted(ALPHABET):
            dist,result = infer(options,weights,op,None)
            target = _grid(dist,64)
            if target not in index:
                if len(pending)>=8192:
                    raise ValueError('too many states')
                index[target] = len(pending)
                pending.append(target)
            states[op] = index[target],result[0]
        out.append(states)
    return out


def suffix_table(lines):
    """Retain the longest observed suffix and whether the start is known.

    For a length < SIZE prefix we only use start-specific counts if it
    matches a training start. An unseen start can never become known later.
    """
    control = Memory(lines,distinct=False)
    known = {ctx for ctx,op in control.table if op is None}
    pending = [(True,())]
    index = {pending[0]:0}
    out = []
    for initial,tail in pending:
        state = {}
        for op in sorted(ALPHABET):
            mask = control.find(tail,len(tail) if initial else SIZE,op)[1]
            new = advance(tail,op,False)
            if initial and (True,new) in known:
                target = True,new
            else:
                while new and (False,new) not in known:
                    new = new[:-1]
                target = False,new
            if target not in index:
                index[target] = len(pending)
                pending.append(target)
            state[op] = index[target],mask
        out.append(state)
    return out


class Compiled:
    def __init__(self,folds):
        self.map,self.hist = shared(folds)
        lines = [*folds[0],*folds[1]]
        self.phase = phase_table(lines)
        self.direct = suffix_table(lines)

    def start(self):
        return Lane(self)


class Lane:
    """An object per enrollment, only monotone serials have meaning.

    Assignment must be checked upstream. A notification of a prior
    completion expires after one decision. Only the source uses its code.
    """
    __slots__ = ('model','step','p','d','normal','tag','packet')
    def __init__(self,model):
        self.model = model
        self.step = self.p = self.d = 0
        self.tag = object()
        self.normal = self.packet = None

    def send(self,status):
        if not self.step:
            raise ValueError('no previous request')
        _check_code(status)
        if status is None:
            return None
        mask = self.model.map.get((status,self.normal))
        conflict = status==409
        if not (mask or conflict):
            return None
        return self.tag,self.step,mask,conflict

    def receive(self,packet):
        if packet is None:
            return False
        # The trusted sender and this local reader share a capability.
        if (type(packet) is not tuple or len(packet)!=4 or packet[0] is not self.tag
                or type(packet[1]) is not int or packet[1]!=self.step or not self.step):
            return False
        _,_,mask,conflict = packet
        if (type(conflict) is not bool or
                (mask is None and not conflict) or
                (mask is not None and (type(mask) is not int or mask not in (1,2,4,8,16,32)))):
            raise ValueError('invalid notice')
        if self.packet is not None and self.packet!=packet:
            raise ValueError('inconsistent notices')
        self.packet = packet
        return True

    def take(self,op):
        if type(op) is not str or op not in ALPHABET:
            raise ValueError('unknown request symbol')
        self.p,p = self.model.phase[self.p][op]
        self.d,d = self.model.direct[self.d][op]
        mask,conflict = self.packet[2:] if self.packet else (None,False)
        self.packet = None
        self.normal = d==1
        self.step += 1
        return p,d,2 if conflict else p,mask or p,mask or d
