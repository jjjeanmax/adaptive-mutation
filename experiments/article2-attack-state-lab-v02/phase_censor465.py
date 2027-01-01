"""Online phase inference with censored transitions on one trusted serial line.

Use a new reader for every binding. A missing completion still has a start.
A skipped call is represented only by a count, if one is independently known.
"""
from collections import Counter, defaultdict
from functools import lru_cache
from math import fsum
from phase_balance464d import Segment
from phase_preflight464e import infer
from phase_request_graph402 import _check_op, _check_code


def _step(row, table):
    dest=defaultdict(float)
    for v,p in row.items():
        for z,w in table[v].items():
            dest[z]+=p*w
    return dict(dest)


def _mix(a,b,fraction):
    return {z:(1-fraction)*p+fraction*b.get(z,0.0) for z,p in a.items()}


def _fit(lines,bridge):
    lines=tuple(tuple(line) for line in lines)
    original=Segment(lines)
    by_phase=defaultdict(Counter)
    changes=defaultdict(Counter)
    for row in lines:
        previous=None
        for op,code,q in row:
            by_phase[q][(q,(op,code))]+=1
            if previous is not None and q!=previous:
                changes[previous][q]+=1
            previous=q
    tokens=sorted({token for counts in by_phase.values() for _,token in counts})
    vertices=sorted(z for counts in by_phase.values() for z in counts)
    table={}
    for v in [None]+vertices:
        row={z:w for t in tokens for z,_,w in original.advance(v,t)}
        if bridge and v is not None:
            # When a segment is cut, an exit may be observed from an interior
            # vertex and may enter an interior vertex of the next phase.
            q=v[0]
            nxt=changes[q]
            if nxt:
                dist={z:nxt[z[0]]/nxt.total()*by_phase[z[0]][z]/by_phase[z[0]].total()
                      for z in vertices}
                row=_mix(row,dist,0.2)
        table[v]=row
    return table


class Filter:
    def __init__(self,lines,*,bridge=False,latent=False):
        if type(bridge) is not bool or type(latent) is not bool:
            raise ValueError('invalid option')
        rows=_fit(lines,bridge)
        self.rows=rows
        self.latent=latent
        predicted=rows
        if latent:
            # Weights of 0,1,2,3 and 4+ losses. Approximate the tail by four.
            predicted={}
            for v,base in rows.items():
                current=base
                parts=[base]
                for _ in range(4):
                    current=_step(current,rows)
                    parts.append(current)
                predicted[v]={z:fsum(w*r[z] for r,w in zip(
                    parts,(.8,.16,.032,.0064,.0016),strict=True)) for z in base}

        @lru_cache(maxsize=16384)
        def options(v,op,code):
            return tuple((z,z[0],p) for z,p in predicted[v].items()
                         if z[1][0]==op and (code is None or z[1][1]==code))
        self.options=options


class Reader:
    def __init__(self,model):
        self.model=model
        self.state={None:1.0}
        self.waiting=None

    def begin(self,op,*,missing=0):
        _check_op(op)
        if self.waiting is not None:
            raise ValueError('unfinished request')
        if type(missing) is not int or not 0<=missing<=64 or (missing and self.model.latent):
            raise ValueError('invalid or double counted loss')
        for _ in range(missing):
            self.state=_step(self.state,self.model.rows)
        next_state,reply=infer(self.model.options,self.state,op,None)
        self.waiting=(op,next_state)
        return reply

    def finish(self,code):
        _check_code(code)
        if self.waiting is None:
            raise ValueError('no active request')
        op,next_state=self.waiting
        if code is None:
            self.state=next_state
        else:
            self.state=infer(self.model.options,self.state,op,code)[0]
        self.waiting=None
