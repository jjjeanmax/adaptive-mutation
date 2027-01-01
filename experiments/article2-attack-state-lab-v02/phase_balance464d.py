"""Fit one vote per distinct outgoing edge within each training segment."""
from collections import Counter,defaultdict
from functools import lru_cache

from phase_forward464c import Transitions
from phase_request_graph402 import _check_op,_check_code


class Segment:
    def __init__(self,lines,*,phase=True):
        # The direct control can use phase boundaries at training time too.
        # Neither variant sees segment boundaries during application.
        rows=defaultdict(Counter)
        marginal=Counter()
        for line in lines:
            previous=last_q=None
            seen=set()
            for op,code,q in line:
                _check_op(op)
                _check_code(code)
                if type(q) is not int or q not in range(6) or code is None:
                    raise ValueError('incomplete training example')
                token=op,code
                v=q,token
                marginal[v]+=1
                edge=previous,v
                if edge not in seen:
                    rows[previous][v]+=1
                    seen.add(edge)
                # The exit belongs to its source segment. Only after counting
                # it does the next segment start a new set of edges.
                if q!=last_q:
                    seen.clear()
                last_q=q
                previous=v if phase else token
        if not marginal:
            raise ValueError('no examples')
        total=sum(marginal.values())
        symbols=defaultdict(list)
        for v in marginal:
            symbols[v[1]].append(v)

        @lru_cache(maxsize=16384)
        def advance(last,item):
            if item not in symbols:
                return tuple((None,q,1/6) for q in range(6))
            row=rows.get(last,{})
            n=sum(row.values())
            answers=[]
            for v in symbols[item]:
                prior=marginal[v]/total
                probability=(.98*row.get(v,0)/n+.02*prior) if n else prior
                answers.append((v if phase else item,v[0],probability))
            return tuple(answers)
        self.advance=advance


def build(lines):
    return [Transitions(lines,phase=False),Transitions(lines),Segment(lines,phase=False),Segment(lines)]
