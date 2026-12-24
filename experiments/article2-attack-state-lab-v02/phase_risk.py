"""Passive reliability of a candidate phase, using only observations already received."""
from collections import deque
from math import exp,isfinite
from statistics import median
import numpy as np

from phase_recovery import RecoveryStream
from phase_background import fragments
from phase_order import _groups
from phase_observations import observe

CURRENT = ['confidence','margin','age','delay']+['leader'+str(i) for i in range(6)]
WINDOWS = (4,12,40)
HISTORY = ['streak','parts','active_span','relative_age','gaps']+[
    f'{field}{k}' for k in WINDOWS for field in ('agreement','mean','floor','change')]


class History:
    def __init__(self):
        self.items = deque(maxlen=max(WINDOWS))
        self.streak = 0

    def append(self,leader,probs,residual_times,end):
        self.streak = min(80,self.streak+1) if self.items and self.items[-1][0]==leader else 1
        self.items.append((leader,probs))
        times = residual_times
        gaps = [b-a for a,b in zip(times,times[1:]) if b-a>.02]
        ratio = min(5.,(end-times[-1])/median(gaps[-6:])) if len(gaps)>=5 else -1.
        row = [self.streak,len(times),times[-1]-times[0] if times else 0.,ratio,len(gaps)]
        for k in WINDOWS:
            seq = list(self.items)[-k:]
            scores = [p[leader] for _,p in seq]
            row.extend([sum(j==leader for j,_ in seq)/len(seq),sum(scores)/len(seq),
                        min(scores),scores[-1]-scores[0]])
        return row


class RiskStream:
    """One overlapping 200 ms view, then a fresh decision every 50 ms per scope."""
    def __init__(self,head):
        self.model,settings = head
        self.base = RecoveryStream(**settings,dense=True)
        self.history = {}
        self.times = {}

    def close(self,scope):
        self.history.pop(scope,None)
        self.times.pop(scope,None)
        self.base.close(scope)

    def cut(self,scope,end,events,sources):
        events = list(events)
        symbols = [observe(e) for e in events]
        x,status = self.base.cut(scope,end,symbols,sources)
        pred = self.model.score(x,status)
        if status in ('missing_source','recovering'):
            self.history.pop(scope,None)
            self.times.pop(scope,None)
            return pred,None,None
        if events:
            e = events[-1]
            self.times[scope] = e['received_s'],e['received_s']-e['occurred_s']
        if pred.reason not in ('supported','uncertain') or scope not in self.times:
            self.history.pop(scope,None)
            return pred,None,None
        p = pred.probabilities
        leader = max(range(6),key=p.__getitem__)
        last,delay = self.times[scope]
        margin = p[leader]-sorted(p)[-2]
        row = [p[leader],margin,end-last,delay]+[float(leader==i) for i in range(6)]
        groups = _groups(self.base.history[scope],.02)
        ends = [part[-1][0] for group in groups for part in fragments(group,self.base.lookup)]
        if scope not in self.history:
            self.history[scope] = History()
        row += self.history[scope].append(leader,p,ends,end)
        return pred,leader,row


class Confidence:
    """Numeric trees only. A low reliability can never assign another phase."""
    def __init__(self,params):
        names = params['features']
        if names not in (CURRENT,CURRENT+HISTORY) or len(params['trees'])!=60:
            raise ValueError('incompatible reliability model')
        self.size = len(names)
        self.trees = params['trees']
        self.bias = params['base']
        self.threshold = params['threshold']
        if not (.5<=self.threshold<1. and isfinite(self.bias)):
            raise ValueError('invalid score')
        for tree in self.trees:
            if not tree:
                raise ValueError('empty tree')
            for i,(feature,split,left,right,value) in enumerate(tree):
                if not (isfinite(value) and isfinite(split) and
                        ((feature==-2 and left==right==-1) or
                         (0<=feature<self.size and i<left<len(tree) and i<right<len(tree)))):
                    raise ValueError('invalid node')

    def probability(self,row):
        x = np.asarray(row[:self.size],dtype=np.float32)
        if x.shape!=(self.size,) or not np.isfinite(x).all():
            raise ValueError('invalid input')
        x = x.tolist()
        total = self.bias
        for tree in self.trees:
            node = tree[0]
            while node[0]!=-2:
                node = tree[node[2] if x[node[0]]<=node[1] else node[3]]
            total += node[4]
        return 1./(1.+exp(-total))

    def apply(self,leader,row):
        if leader is None and row is None:
            return tuple(range(6)),None
        if type(leader) is not int or leader not in range(6) or row is None:
            raise ValueError('missing candidate')
        score = self.probability(row)
        return ((leader,) if score>=self.threshold else tuple(range(6))),score
