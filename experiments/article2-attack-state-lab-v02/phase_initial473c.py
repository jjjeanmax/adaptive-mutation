"""An alternative initial distribution for a serial task's first service call.

Learn a single first non-directory action per training line. For a known
new enrollment it is legitimate to condition on that position. For a
truncated history, include every possible state of the reference machine.
No labels are read by the observer.
"""
from collections import Counter, defaultdict
from functools import reduce
from operator import or_
from phase_scope467 import ALPHABET, _check_code


class Initial:
    def __init__(self, table, lines):
        first=defaultdict(Counter)
        self.rows=table.rows
        for line in lines:
            for op,k,q in line:
                if type(op) is not str or op not in ALPHABET or type(q) is not int or q not in range(6):
                    raise ValueError('bad training row')
                _check_code(k)
                if op!='G':
                    first[op][q]+=1
                    break
        self.counts=dict(first)
        self.support={op:sum(1<<q for q in c) for op,c in first.items()}
        self.any={op:reduce(or_,(r[op][0] for r in table.rows))
                  for op in ALPHABET}

    def start(self, rule, *, enrolled):
        return Stream(self,rule,enrolled)


class Stream:
    def __init__(self,model,rule,enrolled):
        if type(enrolled) is not bool or rule not in ('base','forced','enrolled','safe','simple'):
            raise ValueError('invalid mode or enrollment')
        self.model,self.rule,self.enrolled=model,rule,enrolled
        self.state,self.first,self.pending=0,True,None

    def begin(self,op):
        if self.pending is not None or type(op) is not str or op not in ALPHABET:
            raise ValueError('missing completion or invalid symbol')
        mask,self.pending=self.model.rows[self.state][op]
        if op=='G' or not self.first:
            return mask
        self.first=False
        if self.rule=='base':
            return mask
        start=self.model.support.get(op)
        if self.rule=='forced' or self.enrolled:
            return mask if start is None else start
        if self.rule=='safe':
            # Include the observed-history support and all classes reachable
            # in this frozen model. This is not a statistical guarantee.
            return self.model.any[op] | (start or 0)
        return mask

    def finish(self,code):
        if self.pending is None:
            raise ValueError('no active observation')
        _check_code(code)
        self.state=self.pending.get(code,0)
        self.pending=None
