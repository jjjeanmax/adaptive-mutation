"""When the last status is missing, test the next operation against
observed non-conflict continuations. Preserve both explanations explicitly.
"""

from collections import defaultdict


class Gap:
    MODES = ('base','carry','guard','force','defer')

    def __init__(self, base, carry, lines):
        self.base = base.rows
        self.carry = carry.rows
        self.code = carry.law.code
        self.after = carry.law.after.copy()
        self.allowed = carry.law.allowed.copy()
        self.seen = defaultdict(set)
        for line in lines:
            prev = None
            for op,k,q in line:
                if prev is not None and prev[0]!=self.code:
                    self.seen[1<<prev[1]].add(op)
                prev = k,q

    def start(self, rule):
        if rule not in self.MODES:
            raise ValueError('unknown rule')
        return Cursor(self,rule)


class Cursor:
    def __init__(self, model, rule):
        self.table = model.base if rule=='base' else model.carry
        self.model,self.rule = model,rule
        self.state,self.gap,self.pending = 0,0,None

    def begin(self, op):
        if self.pending is not None:
            raise ValueError('missing completion')
        mask,links = self.table[self.state][op]
        alt = 0
        if self.gap and op not in self.model.seen[self.gap]:
            hypothesis = self.model.after.get(True,0)
            if hypothesis & self.model.allowed.get(op,0) and hypothesis!=mask:
                alt = hypothesis
        self.pending = mask,links,alt
        if alt and self.rule=='guard':
            return mask|alt
        if alt and self.rule=='force':
            return alt
        return mask

    def finish(self, code):
        if self.pending is None:
            raise ValueError('no active request')
        mask,links,alt = self.pending
        if code is not None and (type(code) is not int or not 100<=code<=599):
            raise ValueError('invalid status')
        self.pending = None
        self.state = links.get(code,0)
        # A later conflict supports a possible earlier restart. It cannot
        # prove what the previous status actually was. No retroactive edit.
        if alt and code==self.model.code:
            self.state = (self.state//64)*64+alt
        self.gap = 0
        if (self.rule not in ('base','carry') and code is None and not alt
                and mask in self.model.seen and mask!=1):
            self.gap = mask
