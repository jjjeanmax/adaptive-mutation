"""Passive matched-case training. Training labels are not part of the estimator.

Input margins summarize strictly earlier alerts within one organization.
This module is not a phase labeler or a policy.
"""
from collections import Counter, defaultdict
from math import exp, fsum, log, log1p


def features(state):
    if (type(state) is not tuple or len(state) != 4 or
            any(type(v) is not int or v < 0 for v in state)):
        raise ValueError("invalid margins")
    n, a, d, x = state
    cells = (x, a-x, d-x, n-a-d+x)
    if min(cells) < 0:
        raise ValueError("inconsistent margins")
    return tuple(log1p(k) for k in cells) + tuple(int(k==0) for k in cells)


class PairFit:
    def __init__(self):
        self.by_key = defaultdict(lambda: ([], []))

    def add(self, org, incident, alert, sec, user, state, label):
        if label not in (0,1) or user is None or alert is None:
            return
        self.by_key[org,user,alert][label].append((sec,incident,features(state)))

    def pairs(self):
        for (org,_,_), (pos,neg) in self.by_key.items():
            for a,b in zip(sorted(pos),sorted(neg)):
                yield org, a[2], b[2]

    def freeze(self):
        import numpy as np
        rows = list(self.pairs())
        counts = Counter(j for j,_,_ in rows)
        if not counts:
            raise ValueError("no aligned training pairs")
        mass = np.array([1.0 / (counts[j] * len(counts)) for j,_,_ in rows])
        a = np.array([x for _,x,_ in rows])
        b = np.array([x for _,_,x in rows])
        z = a-b
        center = mass @ ((a+b)/2)
        w = np.zeros(z.shape[1])
        def loss(u):
            return mass @ np.logaddexp(0.,-z@u) + .005*(u@u)
        for _ in range(40):
            f = np.exp(-np.logaddexp(0., z@w))
            g = .01*w - (mass*f)@z
            if np.linalg.norm(g,ord=np.inf) < 1e-10:
                break
            h = .01*np.eye(len(w)) + (z.T*(mass*f*(1.-f)))@z
            direction = np.linalg.solve(h,g)
            scale = 1.
            v = loss(w)
            while scale > 1e-10 and loss(w-scale*direction)>v:
                scale *= .5
            w -= scale*direction
        f = np.exp(-np.logaddexp(0., z@w))
        if not np.linalg.norm(.01*w - (mass*f)@z,ord=np.inf) < 1e-7:
            raise ArithmeticError("conditional fit did not converge")
        return Contrast(tuple(map(float,w)),tuple(map(float,center))), (len(rows), len(counts))


class Contrast:
    def __init__(self, weights, center):
        self.weights, self.center = weights, center

    def predict(self, prior, state):
        if state is None:
            return prior
        t,b,f = prior
        if not (t > 0 and b > 0 and f >= 0 and abs(t+b+f-1)<1e-10):
            raise ValueError("invalid prior")
        delta = fsum(w*(x-m) for w,x,m in
                     zip(self.weights,features(state),self.center,strict=True))
        if delta == 0:
            return prior
        v = log(t) - log(b) + delta
        e = exp(-abs(v))
        low, high = (t+b)*e/(1+e), (t+b)/(1+e)
        return (high, low, f) if v>=0 else (low, high, f)
