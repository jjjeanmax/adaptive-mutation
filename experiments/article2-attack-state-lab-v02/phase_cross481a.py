"""Learn when a frequency table can correct a phase filter out of source.

Both paths run on the symbols of a single enrolled task. Statuses are
always hidden. The true boundary is counted only in the two training folds.
"""
from collections import Counter, defaultdict
from dataclasses import dataclass

from phase_handoff469 import Machine
from phase_pending467b import build
from phase_recency480c import Memory, advance
from phase_scope467 import ALPHABET

RULES = ('defer','direct9','joint','net','union')


@dataclass(frozen=True)
class Prefix:
    state: int = 0
    history: tuple = ()


class Paths:
    def __init__(self, lines):
        self.rows = Machine(build(lines)[0]).rows
        self.direct = Memory(lines,distinct=False)

    def advance(self, prefix, op):
        if type(op) is not str or op not in ALPHABET:
            raise ValueError('unknown action')
        phase,links = self.rows[prefix.state][op]
        tail = prefix.history
        direct = self.direct.find(tail,len(tail),op)[1]
        return (op,phase,direct), Prefix(links[None],advance(tail,op,False))


def observe(row, truth, a, b, first):
    if type(truth) is not int or truth not in range(6):
        raise ValueError('bad training class')
    g = 1 << truth
    row['n'] += 1
    for p in (('', 'first_') if first else ('',)):
        row[p+'gain'] += b==g and a!=g
        row[p+'loss'] += a==g and b!=g
        row[p+'harm'] += bool(g&a) and not g&b
        row[p+'fixed'] += bool(g&b) and not g&a


def out_of_source(path, other):
    stats = defaultdict(Counter)
    for line in other:
        prefix, previous = Prefix(), None
        for op,_,truth in line:
            key,prefix = path.advance(prefix,op)
            _,a,b = key
            if a!=b:
                observe(stats[key],truth,a,b,truth!=previous)
            previous = truth
    return dict(stats)


def wins(x,strict):
    if strict:
        return x['gain']>0 and x['harm']==x['loss']==0
    return (x['gain']>x['loss'] and x['fixed']>=x['harm']
            and x['first_gain']>=x['first_loss'] and x['first_fixed']>=x['first_harm'])


def agreement(stats,strict):
    a,b = stats
    return frozenset(k for k in a.keys() & b.keys() if wins(a[k],strict) and wins(b[k],strict))


class Switch:
    def __init__(self, folds):
        left,right = folds
        if not (left and right) or left is right:
            raise ValueError('two nonempty sources needed')
        self.stats = (out_of_source(Paths(left),right),out_of_source(Paths(right),left))
        self.joint = agreement(self.stats,True)
        self.net = agreement(self.stats,False)
        self.paths = Paths(left+right)

    def step(self,prefix,op):
        key,after = self.paths.advance(prefix,op)
        _,a,b = key
        return (a,b,b if key in self.joint else a,b if key in self.net else a,a|b),after
