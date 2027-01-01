"""Tenant-local history of objects associated with multiple accounts.

Only anonymous, type-separated identifiers are compared. Presence in the
same alert is evidence of co-mention, not of use, consent or task membership.
No incident label, key value or current timestamp enters the learned model.
"""
from collections import Counter, deque
from math import fsum

from phase_case_specificity_fit420 import Fit, bucket
from phase_case_profile import LABELS, MASS


class PeerObjects:
    """One stream per organization. Simultaneous events cannot observe each other."""

    def __init__(self, *, lag=0, omit_period=0):
        if any(type(x) is not int or x<0 for x in (lag,omit_period)):
            raise ValueError('invalid perturbation')
        self._lag,self._period = lag,omit_period
        self._prev = None
        self._step = 0
        self._pending = deque()
        self._history = {}

    def _view(self, user, nodes):
        if user is None or not nodes:
            return None
        total = seen = own = others = many = 0
        for node in nodes:
            h = self._history.get(node)
            if h is None:
                continue
            n,users = h
            total += n
            seen += 1
            own += users.get(user,0)
            peers = len(users)-int(user in users)
            others += int(peers>0)
            many = max(many,peers)
        return len(nodes),seen,total,own,others,many

    def before(self, second, events):
        if type(second) is not int or self._prev is not None and second<=self._prev:
            raise ValueError('one batch per occupied second')
        if type(events) is not tuple or not events:
            raise ValueError('need a batch')
        for person,nodes in events:
            if person is not None and type(person) is not int:
                raise ValueError('invalid account')
            if type(nodes) is not frozenset or not all(
                    type(z) is tuple and len(z)==2 and all(type(i) is int for i in z)
                    for z in nodes):
                raise ValueError('use typed object keys')
        while self._pending and self._pending[0][0]<second:
            _,rows = self._pending.popleft()
            for user,objects in rows:
                for obj in objects:
                    if obj not in self._history:
                        self._history[obj] = [0,Counter()]
                    h = self._history[obj]
                    h[0] += 1
                    h[1][user] += 1
        self._prev = second
        if not self._period or self._step%self._period:
            known = tuple((u,o) for u,o in events if u is not None and o)
            if known:
                self._pending.append((second+self._lag,known))
        self._step += 1
        return tuple(self._view(u,o) for u,o in events)


def layers(alert, state):
    key = alert.keys()[3]
    if key is None or state is None:
        return ()
    count,seen,total,own,others,many = state
    volume = (key,bucket(count),int(seen>0)+int(seen==count),bucket(total))
    if not seen:
        return (volume,)
    # Repeat by the same person versus a new combination, followed by
    # breadth of exposure to peers, conditional on total observations.
    recurring = (volume,bucket(own))
    return (volume,recurring,(recurring,bucket(others),bucket(many)))


class PeerFit:
    def __init__(self):
        self.base = Fit()
        self.tables = [{},{},{}]

    def add(self, rows, grade):
        k = LABELS.index(grade)
        self.base.add([(a,c) for a,c,_ in rows],grade)
        for a,_,state in rows:
            for dest,key in zip(self.tables,layers(a,state)):
                dest.setdefault(key,[0.,0.,0.])[k] += 1/len(rows)

    def freeze(self):
        return PeerModel(self.base.freeze(),tuple({k:tuple(v) for k,v in layer.items()}
                                                 for layer in self.tables))


class PeerModel:
    def __init__(self, base, tables):
        self.base,self.tables = base,tables

    def predict(self, alert, counts, state):
        full,_,p,_ = self.base.predict(alert,counts)
        result = [full,p]
        keys = layers(alert,state)
        for j,table in enumerate(self.tables):
            row = table.get(keys[j]) if j<len(keys) else None
            if row:
                p = tuple((v+MASS*q)/(fsum(row)+MASS) for v,q in zip(row,p,strict=True))
            result.append(p)
        return tuple(result)
