"""Finite receiving constraints for a single registered read.

A task exports one value per input. The observer knows which service
results the recipient accepts for every hypothetical input. It never needs
the actual input or the purpose label. Exhaustive small-domain reference.
"""
from collections import defaultdict
from dataclasses import dataclass
from itertools import product
from math import prod

from phase_effect478 import Job, common, BOTH, ROUTINE, COLLECT


@dataclass(frozen=True)
class Request:
    exported: tuple
    prior: tuple
    protected: tuple
    accepts: tuple

    def __post_init__(self):
        seq = self.exported, self.prior, self.protected, self.accepts
        if any(type(x) is not tuple for x in seq) or len(set(map(len,seq))) != 1:
            raise ValueError('incompatible domains')
        if not 1 <= len(self.prior) <= 64:
            raise ValueError('small finite domain required')
        if any(type(i) is not int for t in seq[:3] for i in t):
            raise ValueError('invalid program')
        if any(type(t) is not frozenset or not t or
               any(type(i) is not int or i < 0 for i in t) for t in self.accepts):
            raise ValueError('expected nonempty sets of service values')


def recovery(task, release):
    if len(release) != len(task.prior):
        raise ValueError('wrong domain')
    possible = defaultdict(set)
    keys = list(zip(task.prior,release))
    for k,p in zip(keys,task.protected):
        possible[k].add(p)
    return tuple(len(possible[k])==1 for k in keys)


def choices(task):
    """Intersection per input class, including classes with no valid code."""
    cells = {}
    groups = []
    for z, f, values in zip(task.prior,task.exported,task.accepts):
        index = (z,f)
        groups.append(index)
        cells[index] = cells.get(index,values) & values
    options = [sorted(v) if v else [-1] for v in cells.values()]
    if prod(map(len,options)) > 65536:
        raise ValueError('outside exact search budget')
    return groups,cells,options


def select(task, method):
    """-1 is a public failure. Include failures when counting recoveries."""
    if method not in ('first','few','protected'):
        raise ValueError('bad selector')
    groups,cells,options = choices(task)
    winner = None
    for picks in product(*options):
        code = dict(zip(cells,picks))
        out = tuple(code[k] for k in groups)
        if method=='first':
            return out
        count = len(set(out))
        exposed = sum(recovery(task,out)) if method=='protected' else 0
        key = exposed,count,out
        if winner is None or key < winner:
            winner = key
    return winner[-1]


@dataclass(frozen=True)
class Decision:
    phase: int | None
    output: tuple
    service: tuple
    stopped: bool = False


def decide(task, rule, observed=True):
    """Use a service result only when there is a registered receiver."""
    if rule not in ('open','copy','last','few','block','limit','phase','stale','cold'):
        raise ValueError('unknown rule')
    stop = (-1,)*len(task.prior)
    if not observed and rule not in ('open','copy'):
        return Decision(None if rule in ('few','limit') else BOTH,stop,stop,True)
    if rule in ('open','copy'):
        return Decision(None,task.exported,select(task,'first'))
    if rule=='few':
        out = select(task,'few')
        return Decision(None,out,out)
    if rule=='last':
        # Previous test 478 with the set of valid codes as the approved function.
        ids = {}
        sig = tuple(ids.setdefault(v,len(ids)) for v in task.accepts)
        extra, out = common(Job(1,sig,task.exported,task.prior))
        reduced = Request(out,task.prior,task.protected,task.accepts)
        return Decision(COLLECT if extra else ROUTINE,out,select(reduced,'first'))
    out = select(task,'protected')
    if rule=='limit':
        return Decision(None,out,out)
    given = sum(recovery(task,task.exported))
    already = sum(recovery(task,stop))
    avoidable = given > sum(recovery(task,out))
    phase = COLLECT if avoidable else ROUTINE if given==already else BOTH
    if rule=='block' and phase!=ROUTINE:
        return Decision(phase,stop,stop,True)
    if phase==ROUTINE:
        return Decision(phase,task.exported,select(task,'first'))
    return Decision(phase,out,out)


def activate(task, prepared_for, prepared, rule, visible):
    """Called at the read boundary for one immutable registry snapshot."""
    if rule=='cold':
        return decide(task,rule,visible)
    if rule=='stale':
        return prepared
    if task is not prepared_for:
        return decide(task,rule,visible)
    return prepared
