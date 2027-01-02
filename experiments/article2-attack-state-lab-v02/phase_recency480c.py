"""Prediction from the recency order of distinct operations on one line.

The current observation has no outcome or label. A fallback is allowed
only when *both* sources independently lost context for this action.
"""
from collections import Counter, defaultdict
from phase_scope467 import ALPHABET

SIZE = len(ALPHABET)


def advance(history, op, distinct=True):
    if type(op) is not str or op not in ALPHABET:
        raise ValueError('bad operation')
    rest = tuple(k for k in history if k != op) if distinct else history
    return (op,) + rest[:SIZE-1]


def contexts(history, count):
    if count < SIZE:
        yield (True, history)
    for k in range(len(history),-1,-1):
        yield (False, history[:k])


def winners(row):
    if not row:
        raise ValueError('no observations')
    peak = max(row.values())
    return sum(1 << q for q,n in row.items() if n == peak)


class Memory:
    def __init__(self, lines, *, distinct=True):
        self.distinct = distinct
        counts = defaultdict(Counter)
        self.seen = defaultdict(int)
        for line in lines:
            history = ()
            for j,(op,_,q) in enumerate(line):
                if type(q) is not int or q not in range(6):
                    raise ValueError('training label')
                after = advance(history,op,distinct)
                self.seen[op] |= 1 << q
                for key in contexts(history,j):
                    counts[key,op][q] += 1
                    counts[key,None][q] += 1
                history = after
        self.table = {k:winners(v) for k,v in counts.items()}

    def find(self, history, count, op):
        for (start,prefix) in contexts(history,count):
            key = (start,prefix),op
            if key in self.table:
                return len(prefix),self.table[key]
        return -1,63

    def fallback(self, history, count, op):
        used,_ = self.find(history,count,op)
        known,other = self.find(history,count,None)
        if used < known and known > 0 and other.bit_count()==1 and self.seen.get(op,0)&other:
            return other
        return 0


class Ranked:
    def __init__(self, folds):
        if len(folds)!=2:
            raise ValueError('expected two sources')
        lines = [line for group in folds for line in group]
        self.folds = [Memory(group) for group in folds]
        self.merged = Memory(lines)
        self.recent = Memory(lines,distinct=False)

    def estimate(self, state, op, mask):
        history,tail,count = state
        if type(op) is not str or op not in ALPHABET or type(mask) is not int or not 1<=mask<64:
            raise ValueError('invalid current observation')
        a,b = (m.fallback(history,count,op) for m in self.folds)
        hint = a if a==b else 0
        return (self.recent.find(tail,count,op)[1],
                self.merged.find(history,count,op)[1], hint or mask, hint | mask)

    @staticmethod
    def initial():
        return (),(),0

    @staticmethod
    def step(state,op):
        history,tail,count = state
        return advance(history,op),advance(tail,op,False),min(count+1,SIZE)
