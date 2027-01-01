"""Compile the serial preflight filter into a finite prediction table.

One table is shared across authenticated serial lines. Allocate a new Reader
when a slot is reassigned. No status is required to issue the current mask.
"""
from math import floor
from phase_balance464d import Segment
from phase_preflight464e import Emissions,infer
from phase_request_graph402 import _check_op,_check_code,OPS


def _grid(p,units):
    """Largest remainders with stable vertex order on ties."""
    if None in p:
        return ((None,units),)
    counts={v:floor(w*units) for v,w in p.items()}
    ranked=sorted(p,key=lambda v:(counts[v]-p[v]*units,v))
    left=units-sum(counts.values())
    if not 0<=left<=len(p):
        raise ValueError('inconsistent posterior')
    for v in ranked[:left]:
        counts[v]+=1
    return tuple(sorted((v,n) for v,n in counts.items() if n))


def compile_table(lines,units=16,*,cap=16384):
    """Enumerate reachable states from the training alphabet only."""
    if type(units) is not int or units<1 or type(cap) is not int or cap<1:
        raise ValueError('invalid table dimensions')
    training=[list(line) for line in lines]
    options=Emissions(Segment(training),training).options
    codes={op:set() for op in OPS}
    for line in training:
        for op,code,_ in line:
            codes[op].add(code)
    table=[]
    pending=[]
    index={}
    def intern(p):
        state=_grid(p,units)
        if state not in index:
            if len(pending)>=cap:
                raise ValueError('state budget exceeded')
            index[state]=len(pending)
            pending.append(state)
        return index[state]
    intern({None:1.0})
    while len(table)<len(pending):
        weights={v:n/units for v,n in pending[len(table)]}
        row={}
        for op in sorted(OPS):
            prior,report=infer(options,weights,op,None)
            follow={None:intern(prior)}
            for code in sorted(codes[op]):
                follow[code]=intern(infer(options,weights,op,code)[0])
            row[op]=(report[0],follow)
        table.append(row)
    return tuple(table)


class Reader:
    __slots__=('table','state','waiting')

    def __init__(self,table):
        self.table=table
        self.state=0
        self.waiting=None

    def begin(self,op):
        _check_op(op)
        if self.waiting is not None:
            raise ValueError('prior call is unfinished')
        mask,self.waiting=self.table[self.state][op]
        return mask

    def finish(self,code):
        _check_code(code)
        if self.waiting is None:
            raise ValueError('no active request')
        self.state=self.waiting.get(code,0)
        self.waiting=None
