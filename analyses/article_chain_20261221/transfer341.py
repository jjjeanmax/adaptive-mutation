"""Passive variable-context classifier, shared across labelled training sources."""
from collections import Counter, defaultdict, deque

ALL=63
DEPTHS=(32,16,8,4,2,1,0)
SUPPORT=12


class Context:
    def __init__(self):
        self.opened=False
        self.past=deque(maxlen=max(DEPTHS))
        self.pending=None

    def begin(self,operation):
        if self.pending is not None or operation not in tuple('GDCOHJRX'):
            raise ValueError('bad operation or sequence')
        self.pending=operation
        past=tuple(self.past)
        return tuple((operation,self.opened,past[-k:] if k else ())
                     for k in DEPTHS if k<=len(past))

    def close(self,status):
        if self.pending is None or type(status) is not int:
            raise ValueError('unmatched response')
        if self.pending=='O' and status==200:
            self.opened=True
        self.past.append((self.pending,status))
        self.pending=None


def fit(rows):
    counts=defaultdict(Counter)
    for stream in rows:
        ctx=Context()
        for op,code,label in stream:
            if type(label) is not int or not 0<=label<6:
                raise ValueError('invalid phase')
            for key in ctx.begin(op):
                counts[key][label]+=1
            ctx.close(code)
    return {k:g for k,g in counts.items() if sum(g.values())>=SUPPORT}


def select(table,keys):
    for k in keys:
        if k in table:
            return table[k]
    return None


def region(counts):
    if not counts:
        return ALL
    result=mass=0
    for level in sorted(set(counts.values()),reverse=True):
        for label,count in counts.items():
            if count==level:
                result |= 1<<label
                mass+=count
        if 20*mass>=19*sum(counts.values()):
            return result
    raise ValueError('empty')


def combine(left,right):
    a,b=region(left),region(right)
    if not left or not right:
        both=region(left or right)
        return a,b,both,both
    # Compare probabilities with exact integer operations.
    n,m=sum(left.values()),sum(right.values())
    merged={q:left[q]*m+right[q]*n for q in set(left)|set(right)}
    return a,b,region(merged),a|b
