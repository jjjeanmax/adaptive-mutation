"""Compile the equal-prior forecast for a service with fully visible calls."""
from phase_admission466 import Lane
from phase_request_graph402 import OPS,_check_code
from phase_renewal466b import Renewal


class Blended:
    """With a fresh 1/2 prior at every step only the vertex marginal matters."""
    def __init__(self,lines):
        model=Renewal(lines,'flat')
        rows=model.ordinary.base.rows
        table={}
        for v,p in rows.items():
            cut=model.table[v]
            table[v]={z:(p[z]+cut[z])*0.5 for z in p}
        self.table=table

    def options(self,gap,mode):
        if gap or mode!='phase':
            raise ValueError('only for complete admissions')
        from functools import lru_cache

        @lru_cache(maxsize=4096)
        def select(v,op,code):
            return tuple((z,z[0],w) for z,w in self.table[v].items()
                         if z[1][0]==op and (code is None or z[1][1]==code))
        return select


def bind(table):
    """Replace integer continuations with references at service startup."""
    steps=[{} for _ in table]
    for i,rows in enumerate(table):
        if len(rows)!=1 or rows[0].keys()!=OPS:
            raise ValueError('only a complete local alphabet')
        for op,(mask,next_ids) in rows[0].items():
            if not 1<=mask<=63 or any(type(j) is not int or not 0<=j<len(table)
                                        for j in next_ids.values()):
                raise ValueError('invalid transition')
            steps[i][op]=mask,{k:steps[j] for k,j in next_ids.items()}
    return steps[0]


class Inline(Lane):
    """The service controls the only admission and completion under its serial lock."""
    __slots__=('start','row','next_by_code')

    def __init__(self,first):
        super().__init__()
        self.row=self.start=first
        self.next_by_code=None

    def accept(self,op):
        ticket=super().accept(op)
        if self.row is None:
            return ticket,63
        mask,self.next_by_code=self.row[op]
        return ticket,mask

    def release(self,ticket,code):
        _check_code(code)
        super().release(ticket)
        if self.row is not None:
            self.row=self.next_by_code.get(code,self.start) if code is not None else None
        self.next_by_code=None
