"""Passive diagnostic of code loss versus the complete loss of registration.

A lost registration is never appended to either history. Its answer exists
only for the offline probe. No lane selection or timing is inferred here.
"""
from functools import lru_cache

from phase_request_graph402 import _check_op
from phase_transfer461c import TRANSFER
from phase_retained462b import Ledger, Votes, learn
from phase_continuation451 import Pending

ARMS = ('slot','typed','retain')
MODES = ('full','loss','delete','block_code','block_delete','mixed')
CLEAR, CODE, ABSENT = range(3)


def channel(mode,i,start):
    """External erasure schedule. Never a model input."""
    if mode not in MODES or type(i) is not int or i<0:
        raise ValueError('invalid pattern or position')
    if type(start) is not int or start not in range(20):
        raise ValueError('invalid block origin')
    if mode=='full':
        return CLEAR
    if mode in ('loss','delete'):
        return (CODE if mode=='loss' else ABSENT) if i%5==4 else CLEAR
    j = (i-start)%20
    if j>=4:
        return CLEAR
    if mode=='mixed':
        # No dependence on absolute position other than the external mask.
        # Alternate which kind of loss starts each successive block.
        parity = ((i-start)//20)%2
        return CODE if int(j>=2)==parity else ABSENT
    return CODE if mode=='block_code' else ABSENT


def train(lines):
    lines = tuple(tuple(line) for line in lines)
    _,_,slot,_,retain = learn(lines)
    typed = Votes()
    for line in lines:
        # Same five offsets and rows as the original slot fit.
        for offset in range(5):
            lane = Ledger()
            for i,(op,code,q) in enumerate(line):
                typed.add(lane.begin(op),op,q)
                lane.finish(None if i%5==offset else code)
    return (lru_cache(maxsize=16384)(slot.issue),
            lru_cache(maxsize=16384)(typed.issue),retain)


class Replay:
    """Independent memory per line. Query never changes the history."""
    def __init__(self,model):
        self.model = model
        self.blind = Ledger()
        self.known = Ledger()

    def probe(self,op):
        _check_op(op)
        def context(lane):
            return lane.prep if op in TRANSFER else lane.recent
        slot,typed,retain = self.model
        a = context(self.known)
        return slot(context(self.blind),op),typed(a,op),retain(a,op)

    def commit(self,op,code):
        self.blind.begin(op)
        self.known.begin(op)
        self.blind.finish(code,forget=code is None)
        self.known.finish(code)


def predict(model,line,mode,start):
    state = Replay(model)
    for i,(op,code,_) in enumerate(line):
        loss = channel(mode,i,start)
        # At ABSENT probe is an offline counterfactual, excluded entirely
        # from operational credit and every subsequent estimator input.
        yield state.probe(op)
        if loss!=ABSENT:
            state.commit(op,None if loss==CODE else code)


def possible(events):
    """Only already seen registrations and callbacks constrain the free slot."""
    cursor = Pending()
    last = -1
    result = {}
    for t,lane,op,status in events:
        if t<=last:
            raise ValueError('unordered or tied clocks')
        last = t
        if lane is None:
            result[t] = frozenset(i for pair in cursor.states
                                  for i,x in enumerate(pair) if x is None)
            cursor.append(op,status)
        else:
            cursor.finish(lane,status)
    return result
