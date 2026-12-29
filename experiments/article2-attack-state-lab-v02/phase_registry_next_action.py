"""Passive projection of two subsequent registry actions. Does not assign an attack phase."""
from collections import Counter
from dataclasses import dataclass
from math import isfinite

DEPLOY, APPROVE = 'deploy', 'tag_approved'
STATUS, HISTORY = 'get_deployed', 'list_deployments'
CATALOG, CURRENT = 'list_checkpoints', 'latest_approved'
FEATURES = (DEPLOY, APPROVE, STATUS, HISTORY, CATALOG, CURRENT)
METHODS = ('prior', 'direct', 'status', 'browsing', 'sequence')


@dataclass(frozen=True)
class Past:
    op: str
    time: float
    stamp: int
    later: float
    later_stamp: int

    def before(self, time, stamp):
        return (self.op in FEATURES and type(self.time) in (float,int)
                and type(self.later) in (float,int) and isfinite(self.time)
                and isfinite(self.later) and type(self.stamp) is int
                and type(self.later_stamp) is int and self.time < self.later < time
                and self.stamp < self.later_stamp < stamp)


def features(history,time,stamp):
    if (type(time) not in (int,float) or not isfinite(time) or type(stamp) is not int):
        raise ValueError('missing current observation')
    items = tuple(item for item in history if item.before(time,stamp))
    if any(a.time>=b.time for a,b in zip(items,items[1:])):
        raise ValueError('nonserial history')
    return tuple(x.op for x in items)


def pattern(seq):
    kinds = set(seq)
    last = next((1 if x==DEPLOY else -1 for x in reversed(seq)
                 if x in (DEPLOY,APPROVE)),0)
    return (int(STATUS in kinds), int(bool(kinds & {STATUS,HISTORY})),
            int(bool(kinds & {CATALOG,CURRENT})), last)


def keys(p):
    status, viewed, listed, last = p
    return ((),(status,),(viewed,listed),(viewed,listed,last))


def train(rows):
    counts = {}
    for p,y in rows:
        if type(y) is not int or y not in (0,1):
            raise ValueError('binary action needed')
        for k in keys(p):
            counts.setdefault(k,Counter())[y]+=1
    if not counts or len(counts[()])!=2:
        raise ValueError('both outcomes needed')
    return {k:(1+v[1])/(2+v.total()) for k,v in counts.items()}


def probabilities(p,table):
    root,one,two,three = keys(p)
    base = table[root]
    browsing = table.get(two,base)
    return (base, float(p[0]), table.get(one,base), browsing, table.get(three,browsing))


def predict(history,time,stamp,table):
    seq = features(history,time,stamp)
    p = pattern(seq)
    scores = probabilities(p,table)
    # Masks 1,2 denote approval or deployment. Mask 3 reports both as possible.
    stable = 1 << int(scores[-1]>=0.5)
    for i in range(len(seq)):
        alt = probabilities(pattern(seq[:i]+seq[i+1:]),table)[-1]
        stable |= 1 << int(alt>=0.5)
        if stable==3:
            break
    return p,scores,stable
