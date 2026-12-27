"""Defensive inference on a complete passive log of two serial client lines.

One tracker per fixed pair of tasks. An arrival has no client label, task
identifier, response, or phase. Only previous matched returns constrain
possible histories. A probabilistic decision never prunes a history.
"""
from functools import lru_cache
from typing import NamedTuple

ALL = 63
GAP = 250_000_000
DEPTH = 48
METHOD = {'GET':0, 'POST':1}
SCALE = 1_000_000


class Track(NamedTuple):
    history: tuple = ()
    last: int = -1
    pending: int = 0


def status_ok(status):
    return type(status) is int and 100<=status<600


def append(state,i,track):
    return (state[0],track) if i else (track,state[1])


@lru_cache(maxsize=8192)
def describe(history,method,service):
    # Only local equality. Distinguish an unavailable status from a failure.
    current = METHOD[method]
    tail = history[::-1]
    result = [current]
    writes = []
    changes = []
    run = 0
    same = 0
    previous = None
    for i,(verb,code,src) in enumerate(tail):
        if i==run and verb==current:
            run += 1
        if i==same and src==service:
            same += 1
        if verb and len(writes)<4:
            writes.append(code)
        if verb!=previous and len(changes)<4:
            changes.append(verb)
        previous = verb
    result.extend((min(4,run),min(6,same)))
    for i in range(4):
        if i<len(tail):
            v,z,s = tail[i]
            result.extend((v,z,int(s==service)))
        else:
            result.extend((-1,-1,-1))
    result.extend((writes+[-1]*4)[:4])
    result.extend((changes+[-1]*4)[:4])
    for n in (4,12):
        rows = tail[:n]
        result.extend((len({r[2] for r in rows}),
                       sum(v for v,_,_ in rows),
                       sum(z==0 for _,z,_ in rows),
                       sum(z==1 for _,z,_ in rows),
                       sum(z==2 for _,z,_ in rows)))
    return tuple(result)


class Alternatives:
    """Branch at intake. A return may reconcile old observations only."""
    def __init__(self,capacity=256):
        if type(capacity) is not int or not 1<=capacity<=256:
            raise ValueError('capacity')
        self.states = {(Track(),Track())}
        self.capacity = capacity
        self.last = -1
        self.open = None
        self.reason = None

    def stop(self,reason='gap'):
        self.reason = self.reason or reason
        self.open = None
        self.states.clear()
        return ()

    def advance(self,at):
        if (self.reason or self.open is not None or type(at) is not int or at<=self.last):
            return self.stop('order')
        self.last = at
        return True

    def begin(self,at,method,service):
        if not self.advance(at):
            return ()
        if (type(method) is not str or method not in METHOD
                or type(service) is not int or service<0):
            return self.stop('input')
        def recent(track):
            if track.pending:
                return None
            return track.history if at-track.last<=GAP else ()
        options = set()
        successors = set()
        for state in self.states:
            candidates = []
            for i,track in enumerate(state):
                h = recent(track)
                if h is None:
                    candidates.append(None)
                else:
                    candidates.append(describe(h,method,service))
                    successors.add((state,i,h))
            if any(candidates):
                options.add(tuple(candidates))
        if not options:
            return self.stop('overlap')
        self.open = METHOD[method],service,successors
        return options

    def closed(self,status):
        if self.open is None or (status is not None and not status_ok(status)):
            return self.stop('status')
        verb,service,successors = self.open
        self.open = None
        # The exact code is used for physical matching only. It cannot
        # become a feature from a return if the service status was missing.
        mark = 0 if status is None else (1 if 200<=status<300 else 2)
        next_states = set()
        for state,i,past in successors:
            h = (*past,(verb,mark,service))[-DEPTH:]
            next_states.add(append(state,i,Track(h,self.last,status or -1)))
            if len(next_states)>self.capacity:
                return self.stop('capacity')
        self.states = next_states
        return True

    def returned(self,at,lane,status):
        if not self.advance(at):
            return False
        if type(lane) is not int or lane not in (0,1) or not status_ok(status):
            return self.stop('return')
        possible = {append(s,lane,s[lane]._replace(pending=0))
                    for s in self.states if s[lane].pending in (-1,status)}
        if not possible:
            return self.stop('conflict')
        self.states = possible
        return True


def tree(table,dimension,width):
    """Read an inert decision table. No pickles, callbacks or executable payloads."""
    if type(table) not in (tuple,list) or not table:
        raise ValueError('table')
    nodes = []
    for i,row in enumerate(table):
        if type(row) not in (tuple,list) or not all(type(v) is int for v in row):
            raise ValueError('row')
        if len(row)==4 and row[0]>=0:
            f,cut,left,right = row
            if f>=width or not i<left<len(table) or not i<right<len(table):
                raise ValueError('branch')
        elif (len(row)!=dimension+1 or row[0]!=-1 or min(row[1:])<0
              or sum(row[1:])!=SCALE):
            raise ValueError('leaf')
        nodes.append(tuple(row))
    nodes = tuple(nodes)

    @lru_cache(maxsize=8192)
    def predict(x):
        node = nodes[0]
        while node[0]!=-1:
            f,cut,left,right = node
            node = nodes[left if 2*x[f]<=cut else right]
        return node[1:]
    return predict


def winner(weights):
    top = max(weights)
    if weights.count(top)!=1:
        return ALL,0
    return 1<<weights.index(top),top


def merge(votes):
    # Keep every line with a possible competing prediction, including ties.
    mask,confidence = 0,SCALE
    for value,prob in votes:
        mask |= value
        confidence = min(confidence,prob)
    return (mask,confidence) if mask else (ALL,0)


def apply(vote,threshold):
    if (type(threshold) is not int or not 50<=threshold<=101 or
            vote[1]<threshold*(SCALE//100)):
        return ALL
    return vote[0]


class Joint:
    """Compare union, preferred client, and a mixture without hard assignment."""
    def __init__(self,phase,owner):
        width = len(describe((),'GET',0))
        self.phase = tree(phase,6,width)
        self.owner = tree(owner,2,2*width)
        self.tracker = Alternatives()

    def compare(self,options):
        direct,hard,mixture = [],[],[]
        owners = 0
        for a,b in options:
            if a is None or b is None:
                owners |= 2 if a is None else 1
                value = winner(self.phase(b if a is None else a))
                direct.append(value)
                hard.append(value)
                mixture.append(value)
                continue
            # Predictions must be invariant to an exchange of pseudonyms.
            first,second = self.phase(a),self.phase(b)
            left,right = winner(first),winner(second)
            direct.extend((left,right))
            w = self.owner(a+b)[1]+self.owner(b+a)[0]
            other = 2*SCALE-w
            if w>=other:
                owners |= 1
                hard.append(left)
            if w<=other:
                owners |= 2
                hard.append(right)
            mixture.append(winner(tuple((x*w+y*other)//(2*SCALE)
                                        for x,y in zip(first,second,strict=True))))
        return merge(direct),merge(hard),merge(mixture),owners or 3

    def begin(self,at,method,service,thresholds):
        options = self.tracker.begin(at,method,service)
        if (not options or type(thresholds) not in (tuple,list) or len(thresholds)!=3):
            return (ALL,ALL,ALL),3
        union,hard,mix,owners = self.compare(options)
        return tuple(apply(v,t) for v,t in zip((union,hard,mix),thresholds,strict=True)),owners
